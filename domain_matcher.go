package main

import (
	"sort"
	"strings"
	"sync"
)

// Record 表示一条域名记录
type Record struct {
	Domain string
	IP     string
	Type   string // whitelist 或 black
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