package main

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/golang/snappy"
)

// Record 表示一条域名记录
type Record struct {
	Domain string
	IP     string
	Type   string // whitelist 或 black
	Update_time int
	Create_time int
}

// IPRecord IP记录结构
type IPRecord struct {
	IP           string   `json:"ip"`
	Risk         string   `json:"risk"`
	Confidence   string   `json:"confidence"`
	ThreatType   []string `json:"threat_type"`
	Tags         []string `json:"tags"`
	Ports        []int    `json:"ports"`
}

// TrieNode DomainTrie节点
type TrieNode struct {
	children map[string]*TrieNode
	isEnd    bool
	record   *Record // 单个记录指针
}

// IPTrieNode IPTrie节点 - 使用int索引优化内存
type IPTrieNode struct {
	children map[int]*IPTrieNode // 使用int作为key，按需分配
	isEnd    bool
	record   *IPRecord // IP记录指针，端口信息直接存储在record中
}

// DomainSuffixMatcher 域名后缀匹配引擎
type DomainSuffixMatcher struct {
	root *TrieNode
	mu   sync.RWMutex
}

// IPPrefixMatcher IP前缀匹配引擎
type IPPrefixMatcher struct {
	root *IPTrieNode
	mu   sync.RWMutex
}

// UnifiedMatcher 统一匹配引擎 - 组合两个独立的引擎
type UnifiedMatcher struct {
	domainMatcher *DomainSuffixMatcher
	ipMatcher     *IPPrefixMatcher
}

// NewDomainSuffixMatcher 创建一个新的域名后缀匹配引擎
func NewDomainSuffixMatcher() *DomainSuffixMatcher {
	return &DomainSuffixMatcher{
		root: &TrieNode{
			children: make(map[string]*TrieNode),
		},
	}
}

// NewIPPrefixMatcher 创建IP前缀匹配引擎
func NewIPPrefixMatcher() *IPPrefixMatcher {
	return &IPPrefixMatcher{
		root: &IPTrieNode{
			children: make(map[int]*IPTrieNode),
		},
	}
}

// NewUnifiedMatcher 创建统一匹配引擎
func NewUnifiedMatcher() *UnifiedMatcher {
	return &UnifiedMatcher{
		domainMatcher: NewDomainSuffixMatcher(),
		ipMatcher:     NewIPPrefixMatcher(),
	}
}

// ============================================
// DomainMatcher 实现方法
// ============================================

// AddRecord 添加一条记录到匹配引擎中
func (dsm *DomainSuffixMatcher) AddRecord(record Record) {
    // 数据预处理部分不需要锁
    labels := strings.Split(record.Domain, ".")
    reversedLabels := reverseStringSlice(labels)
    
    // 只在访问trie结构时加锁
    dsm.mu.Lock()
    defer dsm.mu.Unlock()
    
    current := dsm.root
    for _, label := range reversedLabels {
        if _, exists := current.children[label]; !exists {
            current.children[label] = &TrieNode{
                children: make(map[string]*TrieNode),
            }
        }
        current = current.children[label]
    }
    
    current.isEnd = true
    current.record = &record
}


// Match 查找与输入域名具有最长公共后缀的所有记录
func (dsm *DomainSuffixMatcher) Match(domain string) []Record {
	dsm.mu.RLock()
	defer dsm.mu.RUnlock()

	// 如果输入是IP地址，则不进行匹配
	if isIPAddress(domain) {
		return []Record{}
	}

	// 将域名按"."分割并反转
	labels := strings.Split(domain, ".")
	reversedLabels := reverseStringSlice(labels)

	var allMatches []Record
	current := dsm.root
	
	// 从根节点开始遍历
	for _, label := range reversedLabels {
		// 检查当前节点是否有子节点匹配
		if child, exists := current.children[label]; exists {
			current = child
			
			// 如果这是一个规则的结尾，添加记录到结果中
			if current.isEnd && current.record != nil {
				allMatches = append(allMatches, *current.record)
			}
		} else {
			// 没有匹配的子节点，停止搜索
			break
		}
	}
	
	// 按照域名后缀长度从长到短排序（最长匹配优先）
	sort.Slice(allMatches, func(i, j int) bool {
		return len(strings.Split(allMatches[i].Domain, ".")) > len(strings.Split(allMatches[j].Domain, "."))
	})
	
	return allMatches
}

// UpdateRecord 更新指定域名的记录
func (dsm *DomainSuffixMatcher) UpdateRecord(domain string, newRecord Record) bool {
	dsm.mu.Lock()
	defer dsm.mu.Unlock()

	// 将域名按"."分割并反转
	labels := strings.Split(domain, ".")
	reversedLabels := reverseStringSlice(labels)

	current := dsm.root
	for _, label := range reversedLabels {
		if child, exists := current.children[label]; exists {
			current = child
		} else {
			// 域名不存在
			return false
		}
	}

	// 检查是否是规则结尾
	if !current.isEnd {
		return false
	}

	// 更新记录
	current.record = &newRecord
	return true
}

// DeleteRecord 删除指定域名的记录
func (dsm *DomainSuffixMatcher) DeleteRecord(domain string) bool {
	dsm.mu.Lock()
	defer dsm.mu.Unlock()

	// 将域名按"."分割并反转
	labels := strings.Split(domain, ".")
	reversedLabels := reverseStringSlice(labels)

	// 记录路径上的节点，用于清理空节点
	path := make([]*TrieNode, 0, len(reversedLabels)+1)
	pathLabels := make([]string, 0, len(reversedLabels))
	
	current := dsm.root
	path = append(path, current)
	
	for _, label := range reversedLabels {
		if child, exists := current.children[label]; exists {
			current = child
			path = append(path, current)
			pathLabels = append(pathLabels, label)
		} else {
			// 域名不存在
			return false
		}
	}

	// 检查是否是规则结尾
	if !current.isEnd {
		return false
	}

	// 删除记录
	current.isEnd = false
	current.record = nil

	// 从叶子节点开始，清理没有子节点且不是规则结尾的节点
	for i := len(path) - 1; i > 0; i-- {
		node := path[i]
		if !node.isEnd && len(node.children) == 0 {
			// 删除这个节点
			parent := path[i-1]
			label := pathLabels[i-1]
			delete(parent.children, label)
		} else {
			// 如果节点还有用途，停止清理
			break
		}
	}

	return true
}

// GetMemoryStats 获取内存统计信息
func (dsm *DomainSuffixMatcher) GetMemoryStats() (int, int) {
	dsm.mu.RLock()
	defer dsm.mu.RUnlock()
	
	nodes := 0
	records := 0
	
	var countNodes func(*TrieNode)
	countNodes = func(node *TrieNode) {
		if node == nil {
			return
		}
		nodes++
		if node.isEnd && node.record != nil {
			records++
		}
		for _, child := range node.children {
			countNodes(child)
		}
	}
	
	countNodes(dsm.root)
	return nodes, records
}

// DumpToFileBinary 使用自定义二进制格式保存
func (dsm *DomainSuffixMatcher) DumpToFileBinary(filename string) error {
	dsm.mu.RLock()
	defer dsm.mu.RUnlock()

	file, err := os.Create(filename)
	if err != nil {
		return fmt.Errorf("创建文件失败: %v", err)
	}
	defer file.Close()

	writer := bufio.NewWriter(file)
	defer writer.Flush()

	// 写入魔数和版本
	binary.Write(writer, binary.LittleEndian, uint32(0x4D415443)) // "MATC"
	binary.Write(writer, binary.LittleEndian, uint32(1))          // version

	// 序列化节点
	return dsm.serializeNodeBinary(writer, dsm.root)
}

// LoadFromFileBinary 从自定义二进制格式加载
func (dsm *DomainSuffixMatcher) LoadFromFileBinary(filename string) error {
	dsm.mu.Lock()
	defer dsm.mu.Unlock()

	file, err := os.Open(filename)
	if err != nil {
		return fmt.Errorf("打开文件失败: %v", err)
	}
	defer file.Close()

	reader := bufio.NewReader(file)

	// 读取并验证魔数和版本
	var magic, version uint32
	if err := binary.Read(reader, binary.LittleEndian, &magic); err != nil {
		return fmt.Errorf("读取魔数失败: %v", err)
	}
	if magic != 0x4D415443 {
		return fmt.Errorf("无效的文件格式")
	}
	
	if err := binary.Read(reader, binary.LittleEndian, &version); err != nil {
		return fmt.Errorf("读取版本失败: %v", err)
	}
	if version != 1 {
		return fmt.Errorf("不支持的版本: %d", version)
	}

	// 反序列化节点
	root, err := dsm.deserializeNodeBinary(reader)
	if err != nil {
		return err
	}
	
	dsm.root = root
	return nil
}

// serializeNodeBinary 序列化单个节点（二进制格式）
func (dsm *DomainSuffixMatcher) serializeNodeBinary(writer *bufio.Writer, node *TrieNode) error {
	if node == nil {
		binary.Write(writer, binary.LittleEndian, uint8(0)) // null marker
		return nil
	}

	binary.Write(writer, binary.LittleEndian, uint8(1)) // non-null marker
	
	// 写入isEnd标志
	if node.isEnd {
		binary.Write(writer, binary.LittleEndian, uint8(1))
	} else {
		binary.Write(writer, binary.LittleEndian, uint8(0))
	}

	// 写入记录
	if node.record != nil {
		binary.Write(writer, binary.LittleEndian, uint8(1)) // has record
		record := *node.record
		// 写入域名长度和域名
		binary.Write(writer, binary.LittleEndian, uint32(len(record.Domain)))
		writer.WriteString(record.Domain)
		
		// 写入IP长度和IP
		binary.Write(writer, binary.LittleEndian, uint32(len(record.IP)))
		writer.WriteString(record.IP)
		
		// 写入类型长度和类型
		binary.Write(writer, binary.LittleEndian, uint32(len(record.Type)))
		writer.WriteString(record.Type)
		
		// 写入时间戳
		binary.Write(writer, binary.LittleEndian, uint32(record.Update_time))
		binary.Write(writer, binary.LittleEndian, uint32(record.Create_time))
	} else {
		binary.Write(writer, binary.LittleEndian, uint8(0)) // no record
	}

	// 写入子节点数量
	binary.Write(writer, binary.LittleEndian, uint32(len(node.children)))
	
	// 写入每个子节点
	for label, child := range node.children {
		// 写入标签长度和标签
		binary.Write(writer, binary.LittleEndian, uint32(len(label)))
		writer.WriteString(label)
		
		// 递归序列化子节点
		if err := dsm.serializeNodeBinary(writer, child); err != nil {
			return err
		}
	}

	return nil
}

// deserializeNodeBinary 反序列化单个节点（二进制格式）
func (dsm *DomainSuffixMatcher) deserializeNodeBinary(reader *bufio.Reader) (*TrieNode, error) {
	var marker uint8
	if err := binary.Read(reader, binary.LittleEndian, &marker); err != nil {
		return nil, err
	}
	
	if marker == 0 {
		return nil, nil // null node
	}

	node := &TrieNode{
		children: make(map[string]*TrieNode),
	}

	// 读取isEnd标志
	var isEndMarker uint8
	if err := binary.Read(reader, binary.LittleEndian, &isEndMarker); err != nil {
		return nil, err
	}
	node.isEnd = isEndMarker == 1

	// 读取记录
	var hasRecord uint8
	if err := binary.Read(reader, binary.LittleEndian, &hasRecord); err != nil {
		return nil, err
	}

	if hasRecord == 1 {
		// 读取域名
		var domainLen uint32
		if err := binary.Read(reader, binary.LittleEndian, &domainLen); err != nil {
			return nil, err
		}
		domainBytes := make([]byte, domainLen)
		if _, err := io.ReadFull(reader, domainBytes); err != nil {
			return nil, err
		}
		
		// 读取IP
		var ipLen uint32
		if err := binary.Read(reader, binary.LittleEndian, &ipLen); err != nil {
			return nil, err
		}
		ipBytes := make([]byte, ipLen)
		if _, err := io.ReadFull(reader, ipBytes); err != nil {
			return nil, err
		}
		
		// 读取类型
		var typeLen uint32
		if err := binary.Read(reader, binary.LittleEndian, &typeLen); err != nil {
			return nil, err
		}
		typeBytes := make([]byte, typeLen)
		if _, err := io.ReadFull(reader, typeBytes); err != nil {
			return nil, err
		}
		
		// 读取时间戳
		var updateTime, createTime uint32
		if err := binary.Read(reader, binary.LittleEndian, &updateTime); err != nil {
			return nil, err
		}
		if err := binary.Read(reader, binary.LittleEndian, &createTime); err != nil {
			return nil, err
		}

		record := Record{
			Domain:      string(domainBytes),
			IP:          string(ipBytes),
			Type:        string(typeBytes),
			Update_time: int(updateTime),
			Create_time: int(createTime),
		}
		node.record = &record
	}

	// 读取子节点
	var childCount uint32
	if err := binary.Read(reader, binary.LittleEndian, &childCount); err != nil {
		return nil, err
	}

	for i := uint32(0); i < childCount; i++ {
		// 读取标签
		var labelLen uint32
		if err := binary.Read(reader, binary.LittleEndian, &labelLen); err != nil {
			return nil, err
		}
		labelBytes := make([]byte, labelLen)
		if _, err := io.ReadFull(reader, labelBytes); err != nil {
			return nil, err
		}
		label := string(labelBytes)

		// 递归反序列化子节点
		child, err := dsm.deserializeNodeBinary(reader)
		if err != nil {
			return nil, err
		}
		
		node.children[label] = child
	}

	return node, nil
}

// DumpToFileCompressed 使用Snappy压缩的二进制格式保存
func (dsm *DomainSuffixMatcher) DumpToFileCompressed(filename string) error {
	dsm.mu.RLock()
	defer dsm.mu.RUnlock()

	file, err := os.Create(filename)
	if err != nil {
		return fmt.Errorf("创建文件失败: %v", err)
	}
	defer file.Close()

	// 使用Snappy压缩writer
	compressedWriter := snappy.NewBufferedWriter(file)
	defer compressedWriter.Close()
	
	writer := bufio.NewWriter(compressedWriter)
	defer writer.Flush()

	// 写入魔数和版本
	binary.Write(writer, binary.LittleEndian, uint32(0x4D415443)) // "MATC"
	binary.Write(writer, binary.LittleEndian, uint32(2))          // version 2 (compressed)

	// 序列化节点
	return dsm.serializeNodeBinary(writer, dsm.root)
}

// LoadFromFileCompressed 从Snappy压缩的二进制格式加载
func (dsm *DomainSuffixMatcher) LoadFromFileCompressed(filename string) error {
	dsm.mu.Lock()
	defer dsm.mu.Unlock()

	file, err := os.Open(filename)
	if err != nil {
		return fmt.Errorf("打开文件失败: %v", err)
	}
	defer file.Close()

	// 使用Snappy解压reader
	compressedReader := snappy.NewReader(file)
	reader := bufio.NewReader(compressedReader)

	// 读取并验证魔数和版本
	var magic, version uint32
	if err := binary.Read(reader, binary.LittleEndian, &magic); err != nil {
		return fmt.Errorf("读取魔数失败: %v", err)
	}
	if magic != 0x4D415443 {
		return fmt.Errorf("无效的文件格式")
	}
	
	if err := binary.Read(reader, binary.LittleEndian, &version); err != nil {
		return fmt.Errorf("读取版本失败: %v", err)
	}
	if version != 2 {
		return fmt.Errorf("不支持的版本: %d", version)
	}

	// 反序列化节点
	root, err := dsm.deserializeNodeBinary(reader)
	if err != nil {
		return err
	}
	
	dsm.root = root
	return nil
}

// reverseStringSlice 反转字符串切片
func reverseStringSlice(slice []string) []string {
	reversed := make([]string, len(slice))
	for i, v := range slice {
		reversed[len(slice)-1-i] = v
	}
	return reversed
}

// isIPAddress 简单检查是否为IP地址
func isIPAddress(domain string) bool {
	// 检查是否包含数字和点，且不包含字母（简单判断）
	for _, r := range domain {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') {
			return false
		}
	}
	return strings.Contains(domain, ".") && !strings.Contains(domain, ":") // 排除IPv6
}

// ============================================
// UnifiedMatcher 统一接口方法
// ============================================

// MatchResult 统一匹配结果
type MatchResult struct {
	DomainRecords []Record   `json:"domain_records,omitempty"`
	IPRecords     []IPRecord `json:"ip_records,omitempty"`
	MatchType     string     `json:"match_type"` // "domain" 或 "ip"
}

// Match 统一匹配函数 - 自动判断输入类型并调用对应的匹配引擎
func (um *UnifiedMatcher) Match(input string) MatchResult {
	if isIPAddress(input) {
		// IP匹配
		ipRecords := um.ipMatcher.MatchIP(input)
		return MatchResult{
			IPRecords: ipRecords,
			MatchType: "ip",
		}
	} else {
		// 域名匹配
		domainRecords := um.domainMatcher.Match(input)
		return MatchResult{
			DomainRecords: domainRecords,
			MatchType:     "domain",
		}
	}
}

// AddRecord 统一添加记录 - 根据记录类型自动路由
func (um *UnifiedMatcher) AddRecord(record interface{}) error {
	switch r := record.(type) {
	case Record:
		um.domainMatcher.AddRecord(r)
		return nil
	case IPRecord:
		um.ipMatcher.AddIPRecord(r)
		return nil
	default:
		return fmt.Errorf("不支持的记录类型: %T", record)
	}
}

// UpdateRecord 统一更新记录 - 根据输入类型自动路由
func (um *UnifiedMatcher) UpdateRecord(input string, record interface{}) (bool, error) {
	if isIPAddress(input) {
		// IP更新
		if ipRecord, ok := record.(IPRecord); ok {
			return um.ipMatcher.UpdateIPRecord(input, ipRecord), nil
		}
		return false, fmt.Errorf("IP输入需要IPRecord类型，得到: %T", record)
	} else {
		// 域名更新
		if domainRecord, ok := record.(Record); ok {
			return um.domainMatcher.UpdateRecord(input, domainRecord), nil
		}
		return false, fmt.Errorf("域名输入需要Record类型，得到: %T", record)
	}
}

// DeleteRecord 统一删除记录 - 根据输入类型自动路由
func (um *UnifiedMatcher) DeleteRecord(input string) bool {
	if isIPAddress(input) {
		// IP删除
		return um.ipMatcher.DeleteIPRecord(input)
	} else {
		// 域名删除
		return um.domainMatcher.DeleteRecord(input)
	}
}

// 保留原有的具体类型接口，用于需要明确类型的场景
func (um *UnifiedMatcher) AddDomainRecord(record Record) {
	um.domainMatcher.AddRecord(record)
}

func (um *UnifiedMatcher) AddIPRecord(record IPRecord) {
	um.ipMatcher.AddIPRecord(record)
}

func (um *UnifiedMatcher) MatchDomain(domain string) []Record {
	return um.domainMatcher.Match(domain)
}

func (um *UnifiedMatcher) MatchIP(ip string) []IPRecord {
	return um.ipMatcher.MatchIP(ip)
}

func (um *UnifiedMatcher) UpdateDomainRecord(domain string, newRecord Record) bool {
	return um.domainMatcher.UpdateRecord(domain, newRecord)
}

func (um *UnifiedMatcher) UpdateIPRecord(ip string, newRecord IPRecord) bool {
	return um.ipMatcher.UpdateIPRecord(ip, newRecord)
}

func (um *UnifiedMatcher) DeleteDomainRecord(domain string) bool {
	return um.domainMatcher.DeleteRecord(domain)
}

func (um *UnifiedMatcher) DeleteIPRecord(ip string) bool {
	return um.ipMatcher.DeleteIPRecord(ip)
}

func (um *UnifiedMatcher) GetMemoryStats() (domainNodes, domainRecords, ipNodes, ipRecords int) {
	domainNodes, domainRecords = um.domainMatcher.GetMemoryStats()
	ipNodes, ipRecords = um.ipMatcher.GetMemoryStats()
	return
}

// ============================================
// IPPrefixMatcher 实现方法
// ============================================

func (ipm *IPPrefixMatcher) AddIPRecord(record IPRecord) {
	// 数据预处理部分不需要锁
    ip := record.IP
    var port int
    var hasPort bool
    
    if colonIndex := strings.LastIndex(record.IP, ":"); colonIndex != -1 {
        ipPart := record.IP[:colonIndex]
        portPart := record.IP[colonIndex+1:]
        
        if strings.Count(ipPart, ".") == 3 && !strings.Contains(ipPart, "::") {
            if parsedPort, err := strconv.Atoi(portPart); err == nil && parsedPort > 0 && parsedPort <= 65535 {
                ip = ipPart
                port = parsedPort
                hasPort = true
            }
        }
    }
    
    labels := strings.Split(ip, ".")
    if len(labels) != 4 {
        return // 无效IP格式
    }
    
    // 验证IP段并转换为索引
    indices := make([]int, 4)
    for i, label := range labels {
        index, err := strconv.Atoi(label)
        if err != nil || index < 0 || index > 255 {
            return // 无效IP段
        }
        indices[i] = index
    }
    
    // 只在访问trie结构时加锁
    ipm.mu.Lock()
    defer ipm.mu.Unlock()
    
    current := ipm.root
    for _, index := range indices {
        if _, exists := current.children[index]; !exists {
            current.children[index] = &IPTrieNode{
                children: make(map[int]*IPTrieNode),
            }
        }
        current = current.children[index]
    }
    
    current.isEnd = true
	
	// 如果节点已有记录，合并端口数组
	if current.record != nil {
		 if hasPort {
            // 检查端口是否已存在
            portExists := false
            for _, existingPort := range current.record.Ports {
                if existingPort == port {
                    portExists = true
                    break
                }
            }
            
            if !portExists {
                current.record.Ports = append(current.record.Ports, port)
                sort.Ints(current.record.Ports)
            }
        }

		 // 更新其他字段
        current.record.Risk = record.Risk
        current.record.Confidence = record.Confidence
        current.record.ThreatType = record.ThreatType
        current.record.Tags = record.Tags
	} else {
		// 创建新记录
        newRecord := record
        newRecord.IP = ip
        
        if hasPort {
            newRecord.Ports = []int{port}
        } else {
            newRecord.Ports = nil // 或者 []int{}
        }
        
        current.record = &newRecord
	}
}

func (ipm *IPPrefixMatcher) MatchIP(ip string) []IPRecord {
	ipm.mu.RLock()
	defer ipm.mu.RUnlock()

	// 解析IP:port格式，提取IP和端口
	queryIP := ip
	var queryPort int
	var hasQueryPort bool
	
	if colonIndex := strings.LastIndex(ip, ":"); colonIndex != -1 {
		// 检查是否是IPv4:port格式（排除IPv6）
		ipPart := ip[:colonIndex]
		portPart := ip[colonIndex+1:]
		
		// 简单验证是否为IPv4地址
		if strings.Count(ipPart, ".") == 3 && !strings.Contains(ipPart, "::") {
			if parsedPort, err := strconv.Atoi(portPart); err == nil && parsedPort > 0 && parsedPort <= 65535 {
				queryIP = ipPart
				queryPort = parsedPort
				hasQueryPort = true
			}
		}
	}

	// IP不反转，直接分割
	labels := strings.Split(queryIP, ".")
	if len(labels) != 4 {
		return []IPRecord{} // 无效IP格式
	}
	
	var allMatches []IPRecord
	current := ipm.root
	
	for _, label := range labels {
		// 将字符串转换为整数索引
		index, err := strconv.Atoi(label)
		if err != nil || index < 0 || index > 255 {
			return []IPRecord{} // 无效IP段
		}
		
		if child, exists := current.children[index]; exists {
			current = child
			if current.isEnd && current.record != nil {
				// 如果查询包含端口，需要精确匹配端口
				if hasQueryPort {
					// 检查记录的端口数组中是否包含查询的端口
					portFound := false
					for _, recordPort := range current.record.Ports {
						if recordPort == queryPort {
							portFound = true
							break
						}
					}
					
					// 只有当端口匹配时才返回结果
					if portFound {
						result := *current.record
						// 只返回匹配的端口
						result.Ports = []int{queryPort}
						allMatches = append(allMatches, result)
					}
				} else {
					// 纯IP查询，返回记录和所有端口
					result := *current.record
					allMatches = append(allMatches, result)
				}
			}
		} else {
			break
		}
	}
	
	// 按IP前缀长度排序（最长匹配优先）
	sort.Slice(allMatches, func(i, j int) bool {
		return len(strings.Split(allMatches[i].IP, ".")) > len(strings.Split(allMatches[j].IP, "."))
	})
	
	return allMatches
}

func (ipm *IPPrefixMatcher) UpdateIPRecord(ip string, newRecord IPRecord) bool {
	ipm.mu.Lock()
	defer ipm.mu.Unlock()

	labels := strings.Split(ip, ".")
	if len(labels) != 4 {
		return false // 无效IP格式
	}
	
	current := ipm.root
	for _, label := range labels {
		index, err := strconv.Atoi(label)
		if err != nil || index < 0 || index > 255 {
			return false // 无效IP段
		}
		
		if child, exists := current.children[index]; exists {
			current = child
		} else {
			return false
		}
	}

	if !current.isEnd {
		return false
	}

	// 保留原有端口，更新其他字段
    if current.record != nil {
        current.record.Risk = newRecord.Risk
        current.record.Confidence = newRecord.Confidence
        current.record.ThreatType = newRecord.ThreatType
        current.record.Tags = newRecord.Tags
        // 保持原有的IP和Ports不变
    } else {
        current.record = &newRecord
    }
	return true
}

func (ipm *IPPrefixMatcher) DeleteIPRecord(ipInput string) bool {
	ipm.mu.Lock()
	defer ipm.mu.Unlock()

	// 解析IP:port格式，提取IP和端口
	ip := ipInput
	var targetPort int
	var hasPort bool
	
	if colonIndex := strings.LastIndex(ipInput, ":"); colonIndex != -1 {
		// 检查是否是IPv4:port格式（排除IPv6）
		ipPart := ipInput[:colonIndex]
		portPart := ipInput[colonIndex+1:]
		
		// 简单验证是否为IPv4地址
		if strings.Count(ipPart, ".") == 3 && !strings.Contains(ipPart, "::") {
			if parsedPort, err := strconv.Atoi(portPart); err == nil && parsedPort > 0 && parsedPort <= 65535 {
				ip = ipPart
				targetPort = parsedPort
				hasPort = true
			}
		}
	}

	labels := strings.Split(ip, ".")
	if len(labels) != 4 {
		return false // 无效IP格式
	}
	
	// 记录路径用于清理
	path := make([]*IPTrieNode, 0, len(labels)+1)
	pathIndices := make([]int, 0, len(labels))
	
	current := ipm.root
	path = append(path, current)
	
	for _, label := range labels {
		index, err := strconv.Atoi(label)
		if err != nil || index < 0 || index > 255 {
			return false // 无效IP段
		}
		
		if child, exists := current.children[index]; exists {
			current = child
			path = append(path, current)
			pathIndices = append(pathIndices, index)
		} else {
			return false
		}
	}

	if !current.isEnd || current.record == nil {
		return false
	}

	if hasPort {
		// 删除特定端口
		newPorts := make([]int, 0, len(current.record.Ports))
		found := false
		for _, port := range current.record.Ports {
			if port != targetPort {
				newPorts = append(newPorts, port)
			} else {
				found = true
			}
		}
		
		if !found {
			return false // 端口不存在
		}
		
		if len(newPorts) == 0 {
			// 没有端口了，删除整个记录
			current.isEnd = false
			current.record = nil
			
			// 执行节点清理逻辑
			for i := len(path) - 1; i > 0; i-- {
				node := path[i]
				if !node.isEnd && len(node.children) == 0 {
					parent := path[i-1]
					index := pathIndices[i-1]
					delete(parent.children, index)
				} else {
					break
				}
			}
		} else {
			// 更新端口数组
			current.record.Ports = newPorts
		}
	} else {
		// 删除整个IP记录（所有端口）
		current.isEnd = false
		current.record = nil

		// 清理空节点
		for i := len(path) - 1; i > 0; i-- {
			node := path[i]
			if !node.isEnd && len(node.children) == 0 {
				parent := path[i-1]
				index := pathIndices[i-1]
				delete(parent.children, index)
			} else {
				break
			}
		}
	}

	return true
}

// GetMemoryStats 获取内存统计信息
func (ipm *IPPrefixMatcher) GetMemoryStats() (int, int) {
	ipm.mu.RLock()
	defer ipm.mu.RUnlock()
	
	nodes := 0
	records := 0
	
	var countNodes func(*IPTrieNode)
	countNodes = func(node *IPTrieNode) {
		if node == nil {
			return
		}
		nodes++
		if node.isEnd && node.record != nil {
			records++
		}
		for _, child := range node.children {
			if child != nil {
				countNodes(child)
			}
		}
	}
	
	countNodes(ipm.root)
	return nodes, records
}