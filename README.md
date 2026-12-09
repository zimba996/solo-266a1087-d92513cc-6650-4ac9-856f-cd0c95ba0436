# newc-patchd — 对抗校验的 initramfs 增量补丁 HTTP 服务

面向裸金属装机台，对多段拼接（未压缩段与 gzip 段混合）的 SVR4 newc（魔数
`070701`）initramfs 引导包做**流式对抗校验**与**增量补丁**。所有数据写入
持久卷，解析与下载的额外内存峰值不随包总长增长。

支持**多机型同步换装**：一条 `POST /batch-patches` 订单把同一份补丁流原子地
应用到多个引导包，各包相同正文在卷上只存一份物理数据（全仓内容寻址去重）。

## 设计要点

### 流式、定长缓冲、不随包长/包数增长的内存

* 上传字节先落 `spool/`，再以固定大小缓冲（默认 64 KiB）逐段解析；文件正文
  通过 sink 直接哈希并搬运到内容寻址对象，全程不在内存持有完整文件。
* 批量订单只解析一次补丁流得到增量 delta，再逐包套用：任一时刻内存中只有一个
  包的清单，额外内存不随包数增长。
* 下载合成同样按 chunk 流式产出，`Content-Length` 预先精确计算。
* 实测：正文从 1 MiB 增长到 32 MiB，Python 侧额外内存峰值恒定在约 140 KiB。

### 严格的 newc 对齐约定（与 GNU cpio 一致）

* 头部固定 110 字节，13 个 8 位十六进制字段。
* 名字填充：`pad4(110 + namesize)`，`namesize` 含结尾 NUL。
* 正文填充：正文起点已 4 字节对齐，故为 `pad4(filesize)`。
* 段以 `TRAILER!!!` 结束并补齐到 512 字节块边界。

### 硬链接组语义

* 同一 inode 的成员必须 `nlink`、`mode`、`uid`、`gid` 一致，成员数等于
  `nlink`，否则整单拒收。
* **同组仅末项（按段内出现顺序的最后一个成员）允许带非零正文**；非末项带
  正文、或出现两个非零正文，一律报 `hardlink_inconsistent_body`。
* 全零正文的硬链组是合法的空文件组，末项自动成为空对象的载体。
* 补丁删除/替换带正文的载体路径时，同组留存路径仍保留原对象，且组内
  自动重新选出一个载体；硬链正文不会因为删除某个路径而丢失。

### 整单拒收（all-or-nothing）

任何结构违规都抛出带**段序号（1 起）与字节偏移**的 `RejectError`，HTTP
返回 `422`，已写入的临时对象会回滚，原版号与原数据完全不变，进程继续存活。
覆盖的拒收原因：

| reason | 触发条件 |
| --- | --- |
| `bad_magic` | 段首魔数既非 `070701` 也非 gzip |
| `non_hex_header` | 头部字段不是 8 位十六进制 |
| `bad_alignment` / `bad_block_padding` | 4 字节或 512 字节对齐被破坏 |
| `truncated_body` / `truncated_segment` | 正文或段被截断 |
| `bad_trailer` | 缺少或非法 `TRAILER!!!` |
| `absolute_path` / `path_escapes_root` | 绝对路径、`..`、空路径段 |
| `decompression_limit_exceeded` | gzip 解压超过单段上限（解压炸弹） |
| `truncated_gzip_member` / `gzip_decode_error` | gzip 成员损坏 |
| `hardlink_inconsistent_body` | 硬链组非末项带正文 / 非零正文冲突 |
| `hardlink_group_incomplete` | 硬链成员数与 nlink 不符 |
| `duplicate_path` | 同段内路径重复 |
| `unsupported_entry_type` | 非常规文件/目录/软链/白out 的类型 |

### 批量补丁（POST /batch-patches）

多机型同步换装通用驱动时，逐包提交既重复落盘又可能中途脱节。批量订单把
**同一份多段补丁流**应用到 `targets` 列出的全部包：

```
POST /batch-patches?ticket=<单号>&targets=<pkg>[:<基线版号>][,<pkg>[:<基线版号>]...]
```

* 每个目标包各自套用补丁、保真各自的硬链接组，并各自 `head+1` 升版；响应
  逐包返回 `base_version` 与新版号。
* **同单号原样重交**（相同 ticket、相同 targets、相同字节流）：返回各包
  原版号，`replayed=true`，不产生新版本；**参数或内容有变**返回
  `409 ticket_conflict`。
* **整单原子**：目标为空/重复（`400`）、包缺失（`404`）或已退役（`410`）、
  基线不符（`409 base_version_conflict`）、补丁流畸形超限（`422`，报段号与
  偏移）——任一失败整单拒收，所有目标包保持原版号与原数据。
* 交错并发的批量单、单包单与慢下载：包锁按包名排序获取，批量/单包操作互
  不混版、不死锁；在途下载由钉选（pin）保护，读到的一定是某个完整版本。

### 全仓去重与 GET /storage

* 所有包的正文统一写入全局内容寻址对象库 `objects/<sha256>`：**各包写入的
  相同正文在卷上只存一份物理数据**（含批量单一次解析落盘、跨包共享、跨版本
  共享）。
* 共享对象只要还有未退役版本或在途下载引用就可读；全仓无任何引用后由引用
  计数垃圾回收释放。
* `GET /storage` 返回：

```json
{"objects": 12, "physical_bytes": 3456, "logical_bytes": 9012, "temp_bytes": 0}
```

  * `objects`：卷上唯一对象数；`physical_bytes`：对象实际物理字节（去重后）；
  * `logical_bytes`：全部未退役版本各自引用对象的字节总和（未去重的逻辑量）；
  * `temp_bytes`：`spool/`+`tmp/` 当前字节，空闲时归零。

### 幂等票据与版本

* 补丁必须带 `ticket`（查询参数 `ticket` 或请求头 `Idempotency-Key`）。
* 同单号 + 同字节摘要原样重交：返回原版本号，`replayed=true`，不产生新版本。
* 同单号 + 不同字节摘要（或不同 base 版本）：返回 `409 ticket_conflict`。
* 每次成功补丁版号严格 +1。

### 并发、版本钉选与退役

* 每包一把锁串行化补丁；并发补丁得到连续且不重复的版号。
* 下载某版本时对该版本加内存钉选（pin）；下载期间并发打补丁、退役旧版都不
  影响在途下载，逐文件与链接保持一致。
* 退役版本返回 `410`；其对象在无在途下载后由引用计数垃圾回收释放。
* 钉选计数不跨进程；重启后未退役版本从 SQLite + 清单 + 对象完整恢复，仍可
  下载且字节一致。

### 崩溃恢复（全生效或全未生效）

* 每单（单包或批量）经**单个 SQLite 事务**提交：清单先写临时文件再原子改名，
  对象先改名落位再提交；任何时刻强停，重启后每单在各包只能**全生效或全未
  生效**，已确认版本完整可读。
* 启动清扫（幂等，任意多次重启收敛到同一干净状态）：清理 `spool/`、`tmp/`
  残渣、无版本记录的孤儿清单、无包记录的孤儿目录、无引用对象，并从活跃清单
  重建对象引用计数。
* **旧卷自动升级**：老布局的 `packages/<pkg>/blobs/<sha>` 在启动时迁移进全局
  对象库（相同内容自动合并为一份），旧 `blobs` 表随之删除；原 HTTP 接口不变。

## HTTP API

| 方法与路径 | 说明 |
| --- | --- |
| `GET /health` | 健康检查 |
| `GET /storage` | 唯一对象数、物理/逻辑字节、临时字节 |
| `POST /batch-patches?ticket=<t>&targets=<p>[:<v>][,...]` | 一份补丁流原子应用到多包 |
| `GET /packages` | 列出所有包 |
| `POST /packages?pkg=<id>[&ticket=<t>]` | 上传基线，创建版本 1 |
| `GET /packages/<pkg>` | 包信息与全部版本 |
| `POST /packages/<pkg>/patches?ticket=<t>[&base_version=<n>]` | 提交增量补丁 |
| `GET /packages/<pkg>/versions/<n>` | 流式下载指定版本的标准单段 newc |
| `GET /packages/<pkg>/versions/latest` | 下载当前 HEAD 版本 |
| `DELETE /packages/<pkg>/versions/<n>` | 退役单个版本 |
| `DELETE /packages/<pkg>` | 退役整个包（其全部版本） |

补丁段中删除路径采用 overlay 风格白out：类型为字符设备且
`rdevmajor=rdevminor=0` 的条目表示删除同名路径（幂等，删除不存在的路径不报错）。

批量响应示例：

```json
{"ticket": "REL-42", "replayed": false, "body_digest": "…", "received_bytes": 8192,
 "results": [{"package": "edge-a", "base_version": 3, "version": 4, "head": 4},
             {"package": "edge-b", "base_version": 7, "version": 8, "head": 8}]}
```

错误响应统一为 JSON：

```json
{"error": "bad_magic", "segment": 2, "offset": 512, "detail": "expected 070701 or gzip member, got 4e4f5045"}
```

## 持久卷布局

```
DATA_DIR/
├── meta.sqlite                 # 包、版本、票据、批量票据
├── objects/<sha256>            # 全局内容寻址对象库（全仓一份物理数据）
├── packages/<pkg>/
│   └── manifests/v<n>.json     # 该版本的有序条目清单
├── spool/                      # 上传临时文件，请求结束即清理
└── tmp/                        # 正文落对象库前的临时文件
```

## 配置（环境变量）

| 变量 | 默认值 | 含义 |
| --- | --- | --- |
| `DATA_DIR` | `/data` | 持久卷挂载点 |
| `HOST` / `PORT` | `0.0.0.0` / `8080` | 监听地址 |
| `MAX_UPLOAD_BYTES` | `1073741824` | 单次上传硬上限 |
| `MAX_DECOMPRESSED_SEGMENT` | `268435456` | 单 gzip 段解压上限（防炸弹） |
| `MAX_SEGMENTS` | `4096` | 单包最大段数 |
| `MAX_ENTRIES` | `1000000` | 单包最大条目数 |
| `MAX_NAME_BYTES` / `MAX_TARGET_BYTES` | `4096` | 路径/软链目标上限 |
| `MAX_BATCH_TARGETS` | `128` | 单批量单最大目标包数 |
| `IO_CHUNK` | `65536` | 流式 I/O 缓冲大小 |

## 本地运行与测试

```bash
# 运行服务（开发模式）
DATA_DIR=./data PORT=8080 python3 -m app.main

# 测试（仅标准库）
python3 -I -m unittest discover -s . -t . -v
```

## Docker Compose

```bash
docker compose up --build -d
curl -s http://localhost:8080/health
```

数据保存在命名卷 `newc-data`（挂载到容器内 `/data`）；容器以非 root 用户
`appuser` 运行，并带健康检查。
