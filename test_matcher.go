package main

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"runtime"
	"sort"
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

// TrieNode 表示Trie树中的一个节点
type TrieNode struct {
	children map[string]*TrieNode
	isEnd    bool
	records  []Record // 存储匹配到的记录
}

// DomainSuffixMatcher 域名后缀匹配引擎
type DomainSuffixMatcher struct {
	root *TrieNode
	mu   sync.RWMutex
}

// NewDomainSuffixMatcher 创建一个新的域名后缀匹配引擎
func NewDomainSuffixMatcher() *DomainSuffixMatcher {
	return &DomainSuffixMatcher{
		root: &TrieNode{
			children: make(map[string]*TrieNode),
		},
	}
}

// AddRecord 添加一条记录到匹配引擎中
func (dsm *DomainSuffixMatcher) AddRecord(record Record) {
	dsm.mu.Lock()
	defer dsm.mu.Unlock()

	// 将域名按"."分割并反转
	labels := strings.Split(record.Domain, ".")
	reversedLabels := reverseStringSlice(labels)

	current := dsm.root
	for _, label := range reversedLabels {
		if _, exists := current.children[label]; !exists {
			current.children[label] = &TrieNode{
				children: make(map[string]*TrieNode),
			}
		}
		current = current.children[label]
	}
	
	// 标记为规则结尾并保存记录
	current.isEnd = true
	current.records = append(current.records, record)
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
			
			// 如果这是一个规则的结尾，添加所有记录到结果中
			if current.isEnd {
				allMatches = append(allMatches, current.records...)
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

// GetMemoryStats 获取Trie树的内存统计信息
func (dsm *DomainSuffixMatcher) GetMemoryStats() (nodeCount int, recordCount int) {
	dsm.mu.RLock()
	defer dsm.mu.RUnlock()
	
	return dsm.countNodes(dsm.root)
}

// countNodes 递归计算节点数和记录数
func (dsm *DomainSuffixMatcher) countNodes(node *TrieNode) (nodeCount int, recordCount int) {
	if node == nil {
		return 0, 0
	}
	
	nodeCount = 1 // 当前节点
	recordCount = len(node.records)
	
	// 递归计算子节点
	for _, child := range node.children {
		childNodes, childRecords := dsm.countNodes(child)
		nodeCount += childNodes
		recordCount += childRecords
	}
	
	return nodeCount, recordCount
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

	// 更新记录（替换所有记录为新记录）
	current.records = []Record{newRecord}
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
	current.records = nil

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

	// 写入记录数量和记录
	binary.Write(writer, binary.LittleEndian, uint32(len(node.records)))
	for _, record := range node.records {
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
	var recordCount uint32
	if err := binary.Read(reader, binary.LittleEndian, &recordCount); err != nil {
		return nil, err
	}

	node.records = make([]Record, recordCount)
	for i := uint32(0); i < recordCount; i++ {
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

		node.records[i] = Record{
			Domain:      string(domainBytes),
			IP:          string(ipBytes),
			Type:        string(typeBytes),
			Update_time: int(updateTime),
			Create_time: int(createTime),
		}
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

// loadTestDomains 从文件中加载测试域名
func loadTestDomains(filename string) ([]string, error) {
	file, err := os.Open(filename)
	if err != nil {
		return nil, fmt.Errorf("无法打开文件: %v", err)
	}
	defer file.Close()
	
	var domains []string
	scanner := bufio.NewScanner(file)
	
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line != "" {
			// 根据文件类型处理不同格式
			if strings.Contains(filename, "top1m") {
				// top1m文件格式是 "domain\trank"
				parts := strings.Split(line, "\t")
				if len(parts) > 0 {
					domain := strings.TrimSpace(parts[0])
					if domain != "" {
						domains = append(domains, domain)
					}
				}
			} else {
				// dga文件格式是每行一个域名
				domain := strings.TrimSpace(line)
				if domain != "" {
					domains = append(domains, domain)
				}
			}
		}
	}
	
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("读取文件时出错: %v", err)
	}
	
	return domains, nil
}

// loadDomainsWithLimit 从文件中加载指定数量的域名
func loadDomainsWithLimit(filename string, limit int) ([]string, error) {
	file, err := os.Open(filename)
	if err != nil {
		return nil, fmt.Errorf("无法打开文件: %v", err)
	}
	defer file.Close()
	
	var domains []string
	scanner := bufio.NewScanner(file)
	count := 0
	
	for scanner.Scan() && count < limit {
		line := strings.TrimSpace(scanner.Text())
		if line != "" {
			// 根据文件类型处理不同格式
			if strings.Contains(filename, "top1m") {
				// top1m文件格式是 "domain\trank"
				parts := strings.Split(line, "\t")
				if len(parts) > 0 {
					domain := strings.TrimSpace(parts[0])
					if domain != "" {
						domains = append(domains, domain)
						count++
					}
				}
			} else {
				// dga文件格式是每行一个域名
				domain := strings.TrimSpace(line)
				if domain != "" {
					domains = append(domains, domain)
					count++
				}
			}
		}
	}
	
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("读取文件时出错: %v", err)
	}
	
	return domains, nil
}

// performQueryTest 执行100万次查询测试
func performQueryTest(matcher *DomainSuffixMatcher, testDomains []string, testName string) {
	const numQueries = 1000000
	fmt.Printf("\n开始 %s - 执行 %d 次查询...\n", testName, numQueries)
	
	if len(testDomains) == 0 {
		fmt.Println("没有测试域名可用")
		return
	}
	
	// 统计变量
	totalMatches := 0
	matchedQueries := 0
	
	// 开始计时
	startTime := time.Now()
	
	// 执行100万次查询
	for i := 0; i < numQueries; i++ {
		// 循环使用测试域名
		domain := testDomains[i%len(testDomains)]
		matches := matcher.Match(domain)
		
		if len(matches) > 0 {
			matchedQueries++
			totalMatches += len(matches)
		}
		
		// 每10万次打印进度
		if (i+1)%100000 == 0 {
			elapsed := time.Since(startTime)
			avgTime := float64(elapsed.Nanoseconds()) / float64(i+1)
			fmt.Printf("  已完成 %d 次查询，平均耗时: %.2f ns (%.2f μs)\n", 
				i+1, avgTime, avgTime/1000)
		}
	}
	
	// 计算总耗时和平均耗时
	totalTime := time.Since(startTime)
	avgTimeNs := float64(totalTime.Nanoseconds()) / float64(numQueries)
	avgTimeMicros := avgTimeNs / 1000
	
	// 输出结果
	fmt.Printf("\n%s 结果:\n", testName)
	fmt.Printf("  总查询次数: %d\n", numQueries)
	fmt.Printf("  总耗时: %v\n", totalTime)
	fmt.Printf("  平均单次查询: %.2f ns (%.2f μs)\n", avgTimeNs, avgTimeMicros)
	fmt.Printf("  QPS (每秒查询数): %.0f\n", float64(numQueries)/totalTime.Seconds())
	fmt.Printf("  有匹配结果的查询: %d (%.2f%%)\n", matchedQueries, float64(matchedQueries)*100/float64(numQueries))
	fmt.Printf("  平均每次查询匹配数: %.2f\n", float64(totalMatches)/float64(numQueries))
}

// testDGAMemoryUsage 测试加载2000万条DGA数据的内存使用情况
func testDGAMemoryUsage() {
	const targetCount = 20000000 // 2000万条
	
	// 创建新的匹配引擎
	matcher := NewDomainSuffixMatcher()
	
	// 获取加载前的内存状态
	runtime.GC()
	var m1 runtime.MemStats
	runtime.ReadMemStats(&m1)
	
	fmt.Printf("开始加载DGA数据前的内存使用:\n")
	fmt.Printf("  堆内存分配: %.2f MB\n", float64(m1.Alloc)/1024/1024)
	fmt.Printf("  系统内存: %.2f MB\n", float64(m1.Sys)/1024/1024)
	
	// 从dga_20251216.txt加载前2000万条数据
	fmt.Printf("\n开始从 dga_20251216.txt 加载前 %d 条域名...\n", targetCount)
	startLoad := time.Now()
	
	domains, err := loadDomainsWithLimit("dga_20251216.txt", targetCount)
	if err != nil {
		fmt.Printf("加载域名失败: %v\n", err)
		return
	}
	
	loadDomainsTime := time.Since(startLoad)
	fmt.Printf("读取 %d 条域名耗时: %v\n", len(domains), loadDomainsTime)
	
	// 将域名添加到匹配引擎
	fmt.Printf("开始将域名添加到匹配引擎...\n")
	startAdd := time.Now()
	
	for i, domain := range domains {
		record := Record{
			Domain:      domain,
			IP:          "127.0.0.1",
			Type:        "blacklist", // DGA域名标记为黑名单
			Update_time: int(time.Now().Unix()),
			Create_time: int(time.Now().Unix()),
		}
		matcher.AddRecord(record)
		
		// 每100万条打印一次进度和内存使用
		if (i+1)%1000000 == 0 {
			runtime.GC()
			var mProgress runtime.MemStats
			runtime.ReadMemStats(&mProgress)
			
			fmt.Printf("已添加 %d 条记录...\n", i+1)
			fmt.Printf("  当前堆内存: %.2f MB\n", float64(mProgress.Alloc)/1024/1024)
			fmt.Printf("  当前系统内存: %.2f MB\n", float64(mProgress.Sys)/1024/1024)
		}
	}
	
	addTime := time.Since(startAdd)
	totalTime := time.Since(startLoad)
	
	// 强制垃圾回收并获取最终内存状态
	runtime.GC()
	var m2 runtime.MemStats
	runtime.ReadMemStats(&m2)
	
	// 获取Trie树统计信息
	nodeCount, recordCount := matcher.GetMemoryStats()
	
	fmt.Printf("\n=== 加载完成统计 ===\n")
	fmt.Printf("实际加载域名数量: %d\n", len(domains))
	fmt.Printf("读取域名耗时: %v\n", loadDomainsTime)
	fmt.Printf("构建引擎耗时: %v\n", addTime)
	fmt.Printf("总耗时: %v\n", totalTime)
	
	fmt.Printf("\n=== 内存使用统计 ===\n")
	fmt.Printf("加载后堆内存分配: %.2f MB\n", float64(m2.Alloc)/1024/1024)
	fmt.Printf("加载后系统内存: %.2f MB\n", float64(m2.Sys)/1024/1024)
	fmt.Printf("引擎占用内存: %.2f MB\n", float64(m2.Alloc-m1.Alloc)/1024/1024)
	fmt.Printf("平均每条记录占用: %.2f bytes\n", float64(m2.Alloc-m1.Alloc)/float64(len(domains)))
	
	fmt.Printf("\n=== Trie树结构统计 ===\n")
	fmt.Printf("总节点数: %d\n", nodeCount)
	fmt.Printf("总记录数: %d\n", recordCount)
	fmt.Printf("平均每个节点的记录数: %.2f\n", float64(recordCount)/float64(nodeCount))
	fmt.Printf("节点复用率: %.2f%% (节点数/记录数)\n", float64(nodeCount)*100/float64(recordCount))
	
	// 测试一些查询性能
	fmt.Printf("\n=== 查询性能测试 ===\n")
	if len(domains) > 0 {
		// 测试前10个域名的查询性能
		testQueries := domains[:10]
		if len(testQueries) > 10 {
			testQueries = testQueries[:10]
		}
		
		fmt.Printf("测试 %d 个域名的查询性能:\n", len(testQueries))
		
		totalQueryTime := time.Duration(0)
		totalMatches := 0
		
		for i, domain := range testQueries {
			startQuery := time.Now()
			matches := matcher.Match(domain)
			queryTime := time.Since(startQuery)
			totalQueryTime += queryTime
			totalMatches += len(matches)
			
			fmt.Printf("  域名 %d: %s -> %d 个匹配, 耗时: %v\n", 
				i+1, domain, len(matches), queryTime)
		}
		
		avgQueryTime := totalQueryTime / time.Duration(len(testQueries))
		fmt.Printf("平均查询时间: %v (%d ns)\n", avgQueryTime, avgQueryTime.Nanoseconds())
		fmt.Printf("平均匹配数: %.2f\n", float64(totalMatches)/float64(len(testQueries)))
	}
}

//测试1千万条域名以及增删改查功能
func (dsm *DomainSuffixMatcher) Test10millionDomain(){
	// 创建匹配引擎
	// matcher := NewDomainSuffixMatcher()
	
	// // 从文件读取域名数据
	// fmt.Println("\n开始从 domains_10million.txt 读取域名...")
	// startLoad := time.Now()
	
	// file, err := os.Open("domains_10million.txt")
	// if err != nil {
	// 	fmt.Printf("无法打开文件: %v\n", err)
	// 	return
	// }
	// defer file.Close()
	
	// scanner := bufio.NewScanner(file)
	// count := 0
	
	// // 逐行读取域名并添加到匹配引擎
	// for scanner.Scan() {
	// 	domain := strings.TrimSpace(scanner.Text())
	// 	if domain != "" {
	// 		// 创建默认记录
	// 		record := Record{
	// 			Domain: domain,
	// 			IP:     "127.0.0.1", // 默认IP
	// 			Type:   "whitelist", // 默认类型
	// 			Update_time: 170273648,
	// 			Create_time:  170246728,
	// 		}
	// 		matcher.AddRecord(record)
	// 		count++
			
	// 		// 每100万条打印一次进度
	// 		if count%1000000 == 0 {
	// 			fmt.Printf("已加载 %d 条域名记录...\n", count)
	// 		}
	// 	}
	// }
	
	// if err := scanner.Err(); err != nil {
	// 	fmt.Printf("读取文件时出错: %v\n", err)
	// 	return
	// }
	
	// loadTime := time.Since(startLoad)
	
	// // 强制垃圾回收并获取构建后内存状态
	// runtime.GC()
	// var m2 runtime.MemStats
	// runtime.ReadMemStats(&m2)
	
	// fmt.Printf("\n构建完成！总共加载了 %d 条域名记录\n", count)
	// fmt.Printf("构建引擎耗时: %v\n", loadTime)
	
	// fmt.Printf("\n内存使用统计:\n")
	// fmt.Printf("  构建后堆内存分配: %.2f MB\n", float64(m2.Alloc)/1024/1024)
	// fmt.Printf("  构建后系统内存: %.2f MB\n", float64(m2.Sys)/1024/1024)
	// fmt.Printf("  引擎占用内存: %.2f MB\n", float64(m2.Alloc-m1.Alloc)/1024/1024)
	// fmt.Printf("  平均每条记录占用: %.2f bytes\n", float64(m2.Alloc-m1.Alloc)/float64(count))
	
	// // 获取Trie树统计信息
	// nodeCount, recordCount := matcher.GetMemoryStats()
	// fmt.Printf("\nTrie树结构统计:\n")
	// fmt.Printf("  总节点数: %d\n", nodeCount)
	// fmt.Printf("  总记录数: %d\n", recordCount)
	// fmt.Printf("  平均每个节点的记录数: %.2f\n", float64(recordCount)/float64(nodeCount))
	
	// fmt.Println("\n开始测试域名匹配...")
	
	// // 测试匹配 omega.xi.uga.ru
	// testDomain := "omega.xi.uga.ru"
	// fmt.Printf("\n测试域名: %s\n", testDomain)
	
	// // 单次匹配测试
	// startSingle := time.Now()
	// matches := matcher.Match(testDomain)
	// singleTime := time.Since(startSingle)
	
	// fmt.Printf("单次匹配耗时: %v (%d ns)\n", singleTime, singleTime.Nanoseconds())
	// fmt.Printf("匹配结果数量: %d\n", len(matches))
	
	// // 显示匹配结果（最多显示前5个）
	// for i, match := range matches {
	// 	if i >= 5 {
	// 		fmt.Printf("  ... 还有 %d 个匹配结果\n", len(matches)-5)
	// 		break
	// 	}
	// 	fmt.Printf("  匹配到: %s %s %s\n", match.Domain, match.IP, match.Type)
	// }
	
	// // 多次查询性能测试
	// numQueries := 10000
	// fmt.Printf("\n性能测试 - 查询 %d 次...\n", numQueries)
	
	// startBatch := time.Now()
	// for i := 0; i < numQueries; i++ {
	// 	_ = matcher.Match(testDomain)
	// }
	// batchTime := time.Since(startBatch)
	
	// fmt.Printf("批量查询总耗时: %v\n", batchTime)
	// fmt.Printf("平均单次查询: %.2f ns (%.2f μs)\n", 
	// 	float64(batchTime.Nanoseconds())/float64(numQueries), 
	// 	float64(batchTime.Microseconds())/float64(numQueries))
	
	// // 测试新功能
	// fmt.Println("\n=== 测试新功能 ===")
	
	// // 测试更新功能
	// fmt.Println("\n1. 测试更新功能")
	// updateDomain := "xi.uga.ru"
	// fmt.Printf("更新域名: %s\n", updateDomain)
	
	// // 先查看原始记录
	// originalMatches := matcher.Match(updateDomain)
	// if len(originalMatches) > 0 {
	// 	fmt.Printf("原始记录: %s %s %s\n", originalMatches[0].Domain, originalMatches[0].IP, originalMatches[0].Type)
	// }
	
	// // 更新记录
	// newRecord := Record{
	// 	Domain: updateDomain,
	// 	IP:     "192.168.1.100",
	// 	Type:   "blacklist",
	// 	Update_time: int(time.Now().Unix()),
	// 	Create_time: 170246728,
	// }
	
	// success := matcher.UpdateRecord(updateDomain, newRecord)
	// fmt.Printf("更新结果: %t\n", success)
	
	// if success {
	// 	updatedMatches := matcher.Match(updateDomain)
	// 	if len(updatedMatches) > 0 {
	// 		fmt.Printf("更新后记录: %s %s %s\n", updatedMatches[0].Domain, updatedMatches[0].IP, updatedMatches[0].Type)
	// 	}
	// }
	
	// // 测试删除功能
	// fmt.Println("\n2. 测试删除功能")
	// deleteDomain := "uga.ru"
	// fmt.Printf("删除域名: %s\n", deleteDomain)
	
	// // 删除前查看
	// beforeDelete := matcher.Match(deleteDomain)
	// fmt.Printf("删除前匹配数量: %d\n", len(beforeDelete))
	
	// deleteSuccess := matcher.DeleteRecord(deleteDomain)
	// fmt.Printf("删除结果: %t\n", deleteSuccess)
	
	// if deleteSuccess {
	// 	afterDelete := matcher.Match(deleteDomain)
	// 	fmt.Printf("删除后匹配数量: %d\n", len(afterDelete))
	// }
}

//测试加载二进制和压缩二进制文件
func (dsm *DomainSuffixMatcher) TestLoadFile(){
	// 测试二进制加载
	// fmt.Println("\n4.2 测试二进制加载")
	// newMatcher2 := NewDomainSuffixMatcher()
	
	// fmt.Printf("从二进制文件加载引擎数据: %s\n", binaryFile)
	// startLoadBinary := time.Now()
	// err = newMatcher2.LoadFromFileBinary(binaryFile)
	// loadTimeBinary := time.Since(startLoadBinary)
	
	// if err != nil {
	// 	fmt.Printf("二进制加载失败: %v\n", err)
	// } else {
	// 	fmt.Printf("二进制加载成功，耗时: %v\n", loadTimeBinary)
		
	// 	// 验证加载的数据
	// 	nodeCount3, recordCount3 := newMatcher2.GetMemoryStats()
	// 	fmt.Printf("二进制加载后节点数: %d\n", nodeCount3)
	// 	fmt.Printf("二进制加载后记录数: %d\n", recordCount3)
		
	// 	// 测试匹配功能是否正常
	// 	testMatches2 := newMatcher2.Match(testDomain)
	// 	fmt.Printf("二进制测试匹配结果数量: %d\n", len(testMatches2))
		
	// 	if len(testMatches2) > 0 {
	// 		fmt.Printf("二进制匹配示例: %s %s %s\n", testMatches2[0].Domain, testMatches2[0].IP, testMatches2[0].Type)
	// 	}
	// }
	
	// 测试压缩加载
	// fmt.Println("\n4.3 测试Snappy压缩加载")
	// newMatcher3 := NewDomainSuffixMatcher()
	
	// fmt.Printf("从压缩文件加载引擎数据: %s\n", compressedFile)
	// startLoadCompressed := time.Now()
	// err := newMatcher3.LoadFromFileCompressed(compressedFile)
	// loadTimeCompressed := time.Since(startLoadCompressed)
	
	// if err != nil {
	// 	fmt.Printf("压缩加载失败: %v\n", err)
	// 	return
	// }
	
	// fmt.Printf("压缩加载成功，耗时: %v\n", loadTimeCompressed)
	
	// // 验证加载的数据
	// nodeCount4, recordCount4 := newMatcher3.GetMemoryStats()
	// fmt.Printf("压缩加载后节点数: %d\n", nodeCount4)
	// fmt.Printf("压缩加载后记录数: %d\n", recordCount4)
}

//测试dump为二进制以及压缩二进制文件
func (dsm *DomainSuffixMatcher) TestDumpToFile(){
	// 测试二进制格式
	// fmt.Println("\n3.2 测试二进制格式")
	// binaryFile := "matcher_dump.bin"
	
	// fmt.Printf("将引擎数据保存到二进制文件: %s\n", binaryFile)
	// startDumpBinary := time.Now()
	// err = matcher.DumpToFileBinary(binaryFile)
	// dumpTimeBinary := time.Since(startDumpBinary)
	
	// var binaryFileSize int64
	// if err != nil {
	// 	fmt.Printf("二进制保存失败: %v\n", err)
	// } else {
	// 	fmt.Printf("二进制保存成功，耗时: %v\n", dumpTimeBinary)
		
	// 	// 获取文件大小
	// 	if fileInfo, err := os.Stat(binaryFile); err == nil {
	// 		binaryFileSize = fileInfo.Size()
	// 		fmt.Printf("二进制文件大小: %.2f MB\n", float64(binaryFileSize)/1024/1024)
	// 	}
	// }
	
	// 测试压缩二进制格式
	// fmt.Println("\n3.3 测试Snappy压缩二进制格式")
	//compressedFile := "matcher_dump.snappy"
	
	// fmt.Printf("将引擎数据保存到压缩文件: %s\n", compressedFile)
	// startDumpCompressed := time.Now()
	// err = matcher.DumpToFileCompressed(compressedFile)
	// dumpTimeCompressed := time.Since(startDumpCompressed)
	
	// compressedFileSize int64
	// if err != nil {
	// 	fmt.Printf("压缩保存失败: %v\n", err)
	// } else {
	// 	fmt.Printf("压缩保存成功，耗时: %v\n", dumpTimeCompressed)
		
	// 	// 获取文件大小
	// 	if fileInfo, err := os.Stat(compressedFile); err == nil {
	// 		compressedFileSize = fileInfo.Size()
	// 		fmt.Printf("压缩文件大小: %.2f MB\n", float64(compressedFileSize)/1024/1024)
	// 	}
	// }
}

func main() {
	// 强制垃圾回收并获取初始内存状态
	runtime.GC()
	var m1 runtime.MemStats
	runtime.ReadMemStats(&m1)
	
	fmt.Printf("程序启动时内存使用:\n")
	fmt.Printf("  堆内存分配: %.2f MB\n", float64(m1.Alloc)/1024/1024)
	fmt.Printf("  系统内存: %.2f MB\n", float64(m1.Sys)/1024/1024)
	
	// 测试加载2000万条DGA数据
	fmt.Println("\n=== 测试加载2000万条DGA数据 ===")
	testDGAMemoryUsage()
}