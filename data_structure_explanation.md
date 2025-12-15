# 数据结构设计与工作原理详解

## 1. 数据结构设计

### TrieNode 结构
```go
type TrieNode struct {
    children map[string]*TrieNode  // 子节点映射，key为label，value为对应的子节点
    isEnd    bool                 // 标识该节点是否为某个规则的结尾
    rule     string               // 如果是规则结尾，存储完整的规则字符串
}
```

### DomainSuffixMatcher 结构
```go
type DomainSuffixMatcher struct {
    root *TrieNode     // Trie树的根节点
    mu   sync.RWMutex  // 读写锁，保证并发安全
}
```

## 2. 工作原理

### 2.1 构建过程（AddRule）

对于每个规则域名，我们按照以下步骤构建Trie树：

1. **域名反转**：将域名按`.`分割后反转顺序
   - 例如：`download.baidu.com` → `["com", "baidu", "download"]`

2. **逐层插入**：从根节点开始，逐层创建或遍历节点
   - 第一层：创建或访问`com`节点
   - 第二层：在`com`节点下创建或访问`baidu`节点
   - 第三层：在`baidu`节点下创建或访问`download`节点，并标记为规则结尾

### 2.2 匹配过程（Match）

对于输入域名，匹配过程如下：

1. **域名反转**：同样将输入域名按`.`分割后反转
   - 例如：`456.download.baidu.com` → `["com", "baidu", "download", "456"]`

2. **逐层匹配**：从根节点开始，按反转后的标签顺序逐层匹配
   - 匹配`com`：在根节点的children中查找key为`"com"`的子节点
   - 匹配`baidu`：在`com`节点的children中查找key为`"baidu"`的子节点
   - 匹配`download`：在`baidu`节点的children中查找key为`"download"`的子节点
   - 匹配`456`：在`download`节点的children中查找key为`"456"`的子节点（未找到，停止匹配）

3. **收集结果**：在匹配过程中，遇到标记为规则结尾的节点就将其规则加入结果集

## 3. 示例分析

假设规则库包含：`baidu.com`, `download.baidu.com`, `t.cn`

### 3.1 构建的Trie树结构

```
(root)
   |
   |-- "com"
   |     |
   |     |-- "baidu" (isEnd=true, rule="baidu.com")
   |           |
   |           |-- "download" (isEnd=true, rule="download.baidu.com")
   |
   |-- "cn"
         |
         |-- "t" (isEnd=true, rule="t.cn")
```

### 3.2 查询过程详解

#### 查询 `456.download.baidu.com`

1. 反转标签：`["com", "baidu", "download", "456"]`
2. 逐层匹配：
   - 从根节点开始，查找`children["com"]` → 找到节点A
   - 在节点A中查找`children["baidu"]` → 找到节点B（标记为规则结尾，记录`baidu.com`）
   - 在节点B中查找`children["download"]` → 找到节点C（标记为规则结尾，记录`download.baidu.com`）
   - 在节点C中查找`children["456"]` → 未找到，停止匹配
3. 结果排序：按后缀长度降序排列 → `[download.baidu.com, baidu.com]`

#### 查询 `123.t.cn`

1. 反转标签：`["cn", "t", "123"]`
2. 逐层匹配：
   - 从根节点开始，查找`children["cn"]` → 找到节点D
   - 在节点D中查找`children["t"]` → 找到节点E（标记为规则结尾，记录`t.cn`）
   - 在节点E中查找`children["123"]` → 未找到，停止匹配
3. 结果：`[t.cn]`

## 4. 多子节点匹配机制

当一个父节点下有多个子节点时，匹配过程通过map的key直接查找实现：

```go
// 在Match函数中的关键代码
if child, exists := current.children[label]; exists {
    current = child
    // 如果是规则结尾，添加到结果中
    if current.isEnd {
        matches = append(matches, current.rule)
    }
} else {
    // 没有匹配的子节点，停止搜索
    break
}
```

这种方式的时间复杂度是O(1)（go map的查找复杂度），确保了高效的匹配性能。

## 5. 性能优势

1. **时间复杂度**：O(m)，其中m是查询域名的标签数量，与规则库大小无关
2. **空间效率**：共享前缀的规则会共享Trie树的前缀节点，节省内存
3. **并发安全**：通过读写锁实现高并发读取支持
4. **语义正确性**：严格按照域名标签边界进行匹配，避免字符级别的误匹配