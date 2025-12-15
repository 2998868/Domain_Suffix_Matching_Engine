package main

import (
	"bufio"
	"fmt"
	"math/rand"
	"os"
	"strings"
	"time"
)

// TLD列表
var tlds = []string{"com", "net", "org", "edu", "gov", "mil", "cn", "uk", "de", "fr", "jp", "au", "ca", "ru", "br"}

// 常见单词列表，用于生成域名标签
var commonWords = []string{
	"apple", "banana", "car", "dog", "elephant", "fish", "guitar", "house", "internet", "jungle",
	"kangaroo", "lion", "moon", "night", "ocean", "piano", "queen", "river", "sun", "tree",
	"umbrella", "volcano", "water", "xylophone", "yellow", "zebra", "air", "book", "cloud", "dance",
	"earth", "fire", "gold", "heart", "ice", "juice", "key", "light", "magic", "note",
	"orange", "peace", "quiz", "rain", "star", "time", "unique", "voice", "wind", "young",
	"zone", "alpha", "beta", "gamma", "delta", "epsilon", "zeta", "eta", "theta", "iota",
	"kappa", "lambda", "mu", "nu", "xi", "omicron", "pi", "rho", "sigma", "tau",
	"upsilon", "phi", "chi", "psi", "omega", "server", "data", "cloud", "mobile", "web",
	"app", "tech", "digital", "online", "store", "shop", "blog", "news", "media", "info",
	"photo", "video", "music", "game", "sport", "health", "food", "travel", "hotel", "flight",
	"bank", "money", "invest", "loan", "credit", "insurance", "realty", "auto", "rental", "service",
}

// 生成随机标签
func generateRandomLabel() string {
	// 70%概率使用常见单词，30%概率使用随机字符
	if rand.Float32() < 0.7 {
		return commonWords[rand.Intn(len(commonWords))]
	}
	
	// 生成3-10个字符的随机字符串
	length := rand.Intn(8) + 3
	var sb strings.Builder
	for i := 0; i < length; i++ {
		sb.WriteByte(byte(rand.Intn(26) + 97)) // a-z
	}
	return sb.String()
}

// 生成随机域名
func generateRandomDomain() string {
	// 随机选择TLD
	tld := tlds[rand.Intn(len(tlds))]
	
	// 生成2-4个标签
	labelCount := rand.Intn(3) + 2
	labels := make([]string, labelCount)
	
	// 生成除TLD外的标签
	for i := 0; i < labelCount-1; i++ {
		labels[i] = generateRandomLabel()
	}
	
	// 最后一个是TLD
	labels[labelCount-1] = tld
	
	// 组合域名
	domain := labels[0]
	for i := 1; i < labelCount; i++ {
		domain += "." + labels[i]
	}
	
	return domain
}

func main() {
	// 初始化随机种子
	rand.Seed(time.Now().UnixNano())
	
	// 创建输出文件
	file, err := os.Create("domains_10million.txt")
	if err != nil {
		fmt.Printf("创建文件失败: %v\n", err)
		return
	}
	defer file.Close()
	
	// 创建缓冲写入器
	writer := bufio.NewWriter(file)
	defer writer.Flush()
	
	// 使用map去重
	domainSet := make(map[string]bool)
	
	// 生成域名直到达到1000万条
	targetCount := 10000000
	count := 0
	batchSize := 100000
	lastReport := 0
	
	fmt.Printf("开始生成%d条不重复域名...\n", targetCount)
	
	for count < targetCount {
		// 批量生成域名
		batch := make([]string, 0, batchSize)
		for len(batch) < batchSize && count < targetCount {
			domain := generateRandomDomain()
			if !domainSet[domain] {
				domainSet[domain] = true
				batch = append(batch, domain)
				count++
			}
		}
		
		// 写入批次
		for _, domain := range batch {
			_, err := writer.WriteString(domain + "\n")
			if err != nil {
				fmt.Printf("写入文件失败: %v\n", err)
				return
			}
		}
		
		// 定期报告进度
		if count/100000 > lastReport {
			lastReport = count / 100000
			fmt.Printf("已生成 %d 条域名 (%.2f%%)\n", count, float64(count)*100/float64(targetCount))
			
			// 强制刷新缓冲区
			writer.Flush()
		}
	}
	
	fmt.Printf("域名生成完成！总共生成 %d 条不重复域名。\n", count)
	fmt.Println("文件保存为 domains_10million.txt")
}