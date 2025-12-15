# 内存优化策略

## 1. 当前实现的内存使用分析

对于千万级域名规则，我们需要仔细评估当前实现的内存消耗：

### 1.1 内存占用估算

假设我们有2000万条规则，平均每条规则有3个标签：

1. **TrieNode对象**：
   - 每个TrieNode包含：
     - map[string]*TrieNode (children)
     - bool (isEnd)
     - string (rule)
   - 估计每个TrieNode对象约占用64字节

2. **字符串存储**：
   - 每个标签字符串平均长度为6字符
   - Go中字符串对象约占用24字节(结构体)+字符串长度

3. **Map结构开销**：
   - 每个map需要额外的哈希表结构开销

### 1.2 粗略估算

如果2000万条规则，平均每条3个标签，且有一定重叠：
- 实际TrieNode节点数可能在3000万左右
- 每个节点64字节 = ~1.9GB
- 字符串存储约500MB
- Map开销约500MB
- 总计约2.9GB

这个内存占用在现代服务器上是可以接受的，但仍有优化空间。

## 2. 内存优化方案

### 2.1 字符串池化（String Interning）

通过复用相同标签字符串来减少内存占用：

```go
type StringPool struct {
    pool map[string]string
    mu   sync.RWMutex
}

func (sp *StringPool) Get(s string) string {
    sp.mu.RLock()
    if interned, exists := sp.pool[s]; exists {
        sp.mu.RUnlock()
        return interned
    }
    sp.mu.RUnlock()
    
    sp.mu.Lock()
    defer sp.mu.Unlock()
    if interned, exists := sp.pool[s]; exists {
        return interned
    }
    sp.pool[s] = s
    return s
}
```

### 2.2 使用数组替代Map

对于标签相对固定的场景，可以使用排序数组替代map：

```go
type TrieNodeOptimized struct {
    children []*ChildNode  // 按标签排序的数组
    isEnd    bool
    rule     string
}

type ChildNode struct {
    label string
    node  *TrieNodeOptimized
}
```

通过二分查找定位子节点，虽然查找时间从O(1)变为O(log n)，但空间效率更高。

### 2.3 节点压缩

合并只有一个子节点的路径：

```
原始结构：
(root) -> com -> baidu -> download

压缩后：
(root) -> [com,baidu,download]
```

### 2.4 分层存储

将热点数据放在内存中，冷数据放在SSD上，通过LRU缓存机制访问。

## 3. 进一步优化建议

### 3.1 增量加载
```go
// 按需加载Trie树的部分节点
func (dsm *DomainSuffixMatcher) LoadRulesBatch(rules []string) {
    // 批量加载规则，减少锁竞争
}
```

### 3.2 规则预处理
```go
// 对规则进行预处理，去除无效或重复规则
func preprocessRules(rules []string) []string {
    // 去重、排序、过滤无效规则
    return uniqueAndValidRules
}
```

### 3.3 内存映射文件
对于超大规模规则库，可以考虑使用内存映射文件技术，将Trie树结构直接映射到内存中。

## 4. 监控和调优

### 4.1 内存使用监控
```go
import "runtime"

func (dsm *DomainSuffixMatcher) MemoryStats() {
    var m runtime.MemStats
    runtime.ReadMemStats(&m)
    fmt.Printf("Alloc = %v MiB", bToMb(m.Alloc))
    fmt.Printf("TotalAlloc = %v MiB", bToMb(m.TotalAlloc))
    fmt.Printf("Sys = %v MiB", bToMb(m.Sys))
    fmt.Printf("NumGC = %v", m.NumGC)
}

func bToMb(b uint64) uint64 {
    return b / 1024 / 1024
}
```

### 4.2 性能分析
```bash
# 使用Go内置的pprof工具进行性能分析
go test -bench=. -memprofile=mem.prof
go tool pprof mem.prof
```

## 5. 结论

对于2000万条规则的场景，原始实现的内存占用大约在3GB左右，这在现代服务器环境中是可以接受的。但如果要进一步优化内存使用，可以采用上述的优化策略：

1. **优先级最高**：字符串池化，可节省约20-30%内存
2. **优先级中等**：节点压缩和数组替代Map，可节省约15-25%内存
3. **优先级较低**：分层存储，适用于超大规模场景

实际应用中应根据具体的硬件资源和性能要求选择合适的优化策略。