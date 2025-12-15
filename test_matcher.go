package main

import (
	"bufio"
	"fmt"
	"os"
	"runtime"
	"strings"
	"time"
)

func main() {
	// 强制垃圾回收并获取初始内存状态
	runtime.GC()
	var m1 runtime.MemStats
	runtime.ReadMemStats(&m1)
	
	fmt.Printf("程序启动时内存使用:\n")
	fmt.Printf("  堆内存分配: %.2f MB\n", float64(m1.Alloc)/1024/1024)
	fmt.Printf("  系统内存: %.2f MB\n", float64(m1.Sys)/1024/1024)
	
	// 创建匹配引擎
	matcher := NewDomainSuffixMatcher()
	
	// 从文件读取域名数据
	fmt.Println("\n开始从 domains_10million.txt 读取域名...")
	startLoad := time.Now()
	
	file, err := os.Open("domains_10million.txt")
	if err != nil {
		fmt.Printf("无法打开文件: %v\n", err)
		return
	}
	defer file.Close()
	
	scanner := bufio.NewScanner(file)
	count := 0
	
	// 逐行读取域名并添加到匹配引擎
	for scanner.Scan() {
		domain := strings.TrimSpace(scanner.Text())
		if domain != "" {
			// 创建默认记录
			record := Record{
				Domain: domain,
				IP:     "127.0.0.1", // 默认IP
				Type:   "whitelist", // 默认类型
			}
			matcher.AddRecord(record)
			count++
			
			// 每100万条打印一次进度
			if count%1000000 == 0 {
				fmt.Printf("已加载 %d 条域名记录...\n", count)
			}
		}
	}
	
	if err := scanner.Err(); err != nil {
		fmt.Printf("读取文件时出错: %v\n", err)
		return
	}
	
	loadTime := time.Since(startLoad)
	
	// 强制垃圾回收并获取构建后内存状态
	runtime.GC()
	var m2 runtime.MemStats
	runtime.ReadMemStats(&m2)
	
	fmt.Printf("\n构建完成！总共加载了 %d 条域名记录\n", count)
	fmt.Printf("构建引擎耗时: %v\n", loadTime)
	
	fmt.Printf("\n内存使用统计:\n")
	fmt.Printf("  构建后堆内存分配: %.2f MB\n", float64(m2.Alloc)/1024/1024)
	fmt.Printf("  构建后系统内存: %.2f MB\n", float64(m2.Sys)/1024/1024)
	fmt.Printf("  引擎占用内存: %.2f MB\n", float64(m2.Alloc-m1.Alloc)/1024/1024)
	fmt.Printf("  平均每条记录占用: %.2f bytes\n", float64(m2.Alloc-m1.Alloc)/float64(count))
	
	fmt.Printf("\n详细内存信息:\n")
	fmt.Printf("  总分配次数: %d\n", m2.Mallocs-m1.Mallocs)
	fmt.Printf("  总释放次数: %d\n", m2.Frees-m1.Frees)
	fmt.Printf("  活跃对象数: %d\n", (m2.Mallocs-m1.Mallocs)-(m2.Frees-m1.Frees))
	fmt.Printf("  GC次数: %d\n", m2.NumGC-m1.NumGC)
	
	// 获取Trie树统计信息
	nodeCount, recordCount := matcher.GetMemoryStats()
	fmt.Printf("\nTrie树结构统计:\n")
	fmt.Printf("  总节点数: %d\n", nodeCount)
	fmt.Printf("  总记录数: %d\n", recordCount)
	fmt.Printf("  平均每个节点的记录数: %.2f\n", float64(recordCount)/float64(nodeCount))
	
	// 估算Trie树内存占用
	// 每个TrieNode大概占用: map指针(8) + bool(1) + slice指针(24) ≈ 33字节 + map开销 + slice开销
	estimatedNodeMemory := float64(nodeCount) * 100 // 估算每个节点100字节（包括map开销）
	estimatedRecordMemory := float64(recordCount) * 64 // 估算每个Record 64字节（3个字符串）
	totalEstimated := estimatedNodeMemory + estimatedRecordMemory
	
	fmt.Printf("\n内存占用估算:\n")
	fmt.Printf("  节点内存估算: %.2f MB\n", estimatedNodeMemory/1024/1024)
	fmt.Printf("  记录内存估算: %.2f MB\n", estimatedRecordMemory/1024/1024)
	fmt.Printf("  总估算内存: %.2f MB\n", totalEstimated/1024/1024)
	fmt.Printf("  压缩比: %.2f%% (实际/估算)\n", float64(m2.Alloc-m1.Alloc)/totalEstimated*100)
	
	fmt.Println("\n开始测试域名匹配...")
	
	// 测试匹配 omega.xi.uga.ru
	testDomain := "omega.xi.uga.ru"
	fmt.Printf("\n测试域名: %s\n", testDomain)
	
	// 单次匹配测试
	startSingle := time.Now()
	matches := matcher.Match(testDomain)
	singleTime := time.Since(startSingle)
	
	fmt.Printf("单次匹配耗时: %v (%d ns)\n", singleTime, singleTime.Nanoseconds())
	fmt.Printf("匹配结果数量: %d\n", len(matches))
	
	// 显示匹配结果（最多显示前5个）
	for i, match := range matches {
		if i >= 5 {
			fmt.Printf("  ... 还有 %d 个匹配结果\n", len(matches)-5)
			break
		}
		fmt.Printf("  匹配到: %s %s %s\n", match.Domain, match.IP, match.Type)
	}
	
	// 多次查询性能测试
	numQueries := 10000
	fmt.Printf("\n性能测试 - 查询 %d 次...\n", numQueries)
	
	startBatch := time.Now()
	for i := 0; i < numQueries; i++ {
		_ = matcher.Match(testDomain)
	}
	batchTime := time.Since(startBatch)
	
	fmt.Printf("批量查询总耗时: %v\n", batchTime)
	fmt.Printf("平均单次查询: %.2f ns (%.2f μs)\n", 
		float64(batchTime.Nanoseconds())/float64(numQueries), 
		float64(batchTime.Microseconds())/float64(numQueries))
	
}