import random
import string

# TLD列表
tlds = ["com", "net", "org", "edu", "gov", "mil", "cn", "uk", "de", "fr", "jp", "au", "ca", "ru", "br"]

# 常见单词列表，用于生成域名标签
common_words = [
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
]

def generate_random_label():
    """生成随机标签"""
    # 70%概率使用常见单词，30%概率使用随机字符
    if random.random() < 0.7:
        return random.choice(common_words)
    
    # 生成3-10个字符的随机字符串
    length = random.randint(3, 10)
    return ''.join(random.choices(string.ascii_lowercase, k=length))

def generate_random_domain():
    """生成随机域名"""
    # 随机选择TLD
    tld = random.choice(tlds)
    
    # 生成2-4个标签
    label_count = random.randint(2, 4)
    labels = []
    
    # 生成除TLD外的标签
    for i in range(label_count - 1):
        labels.append(generate_random_label())
    
    # 最后一个是TLD
    labels.append(tld)
    
    # 组合域名
    return '.'.join(labels)

def main():
    """主函数"""
    # 设置随机种子
    random.seed()
    
    # 创建输出文件
    with open("domains_10million.txt", "w", encoding="utf-8") as file:
        # 使用集合去重
        domain_set = set()
        
        # 生成域名直到达到1000万条
        target_count = 10000000
        count = 0
        last_report = 0
        
        print(f"开始生成{target_count}条不重复域名...")
        
        while count < target_count:
            domain = generate_random_domain()
            if domain not in domain_set:
                domain_set.add(domain)
                file.write(domain + "\n")
                count += 1
                
                # 定期报告进度
                if count // 100000 > last_report:
                    last_report = count // 100000
                    print(f"已生成 {count} 条域名 ({count/target_count*100:.2f}%)")
                    
                    # 强制刷新缓冲区
                    file.flush()
        
        print(f"域名生成完成！总共生成 {count} 条不重复域名。")
        print("文件保存为 domains_10million.txt")

if __name__ == "__main__":
    main()