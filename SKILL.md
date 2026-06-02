# PyArmor BCC 静态解密与反编译

当用户要求"解密PyArmor/BCC反编译/还原pyarmor保护的exe/提取BCC原生函数/pyinstaller逆向"时使用。

## 适用场景

- PyInstaller 打包 + PyArmor v8/v9 BCC 模式保护的 Windows Python EXE
- 纯静态分析，不需要运行目标样本
- 产出：带名称的 opcode 流、函数映射、控制流结构、还原源码

## 前置依赖

- `pyinstxtractor`（解包 PyInstaller EXE）
- `Pyarmor-Static-Unpack-1shot`（静态密钥推导 + 反汇编），位于 `/tmp/Pyarmor-Static-Unpack-1shot/`
- `radare2`（反汇编 ELF）
- Python 3 + `pycryptodome`

## Pyarmor-Static-Unpack-1shot 使用

项目地址：https://github.com/Lil-House/Pyarmor-Static-Unpack-1shot
本地路径：`/tmp/Pyarmor-Static-Unpack-1shot/`

### 功能

- 纯静态解密 PyArmor 8.0–9.2.x 保护的 .pyc 文件
- 自动推导 AES 密钥（从 pyarmor_runtime.pyd/.so 中提取）
- 输出：反汇编 (.das)、反编译 (.cdc.py)、BCC ELF (.bcc.*.elf)、序列化数据 (.seq)

### 用法

```bash
# 确保 oneshot/pyarmor-1shot 二进制存在（从 releases 下载或自行编译 pycdc/）
cd /tmp/Pyarmor-Static-Unpack-1shot

# 对 pyinstxtractor 解包后的目录执行一键解密
python3 oneshot/shot.py /path/to/extracted_dir/

# 指定 runtime（当自动检测失败时）
python3 oneshot/shot.py /path/to/extracted_dir/ -r /path/to/pyarmor_runtime.pyd

# 输出到指定目录
python3 oneshot/shot.py /path/to/extracted_dir/ -o /tmp/output/
```

### 产出文件

| 后缀 | 内容 |
|------|------|
| `.1shot.das` | 字节码反汇编（精确） |
| `.1shot.cdc.py` | 反编译源码（可能不完整） |
| `.1shot.seq` | 序列化中间数据 |
| `.1shot.bcc.win-x64.elf` | BCC 模式的原生 ELF（x86-64） |
| `.1shot.bcc.darwin-arm64.elf` | BCC 模式的原生 ELF（ARM64） |
| `.1shot.raw` | 原始加密数据（需 `--export-raw-data`） |

### 内部解密流程（shot.py 核心逻辑）

1. **检测**：扫描目录找到所有 `PY` 开头的加密数据和 `pyarmor_runtime` 库
2. **密钥提取**：从 `pyarmor_runtime.pyd` 中定位数据段，按偏移提取三段密钥材料 + RSA 公钥，MD5 哈希得到 AES-128 key
3. **判断保护类型**：offset 20 处 dword，`8`=普通字节码加密，`9`=BCC 模式
4. **普通模式解密**：AES-CTR（initial_value=2）直接解密得到 .pyc 字节码
5. **BCC 模式解密**：
   - 从 offset 28 取密文起点和长度
   - 从 offset 36:40 + 44:52 拼接 12 字节 nonce
   - AES-CTR 解密得到 BCC 载荷（含多段：ELF + stub）
   - 按段头解析：`[offset, length, arch_id, next_offset]` 每 16 字节一个段描述
   - 分离出 ELF（原生码）和剩余的 Python stub 字节码
6. **反汇编/反编译**：调用 `pyarmor-1shot` 二进制处理解密后的字节码

### 原理深度分析（runtime.py）

#### 密钥提取算法（extract_info_win64）

pyarmor_runtime.pyd 中定位 `"pyarmor-vax"` 字符串作为锚点，该字符串始终在 pyd 数据段偏移 `0x2C` 处。以此反算出数据段基址后，按固定偏移提取三段材料：

```python
# 对齐到数据段基址
data = bytes_sub(file_data, anchor_pos - 0x2C, 1MB)

# part_1：直接取 offset 0x2C 处 20 字节（含序列号 part_1[12:18]）
part_1 = data[0x2C : 0x2C+20]

# XOR 解码（如果 data[0x4C] != 0，表示有一段被 XOR 混淆）
if dword(data, 0x4C) != 0:
    xor_flag_offset = 0x60 + dword(data, 0x48)
    xor_target_offset = 0x60 + dword(data, 0x50)
    xor_length = int.from_bytes(data[xor_flag+1 : xor_flag+4], 'little')
    for i in range(xor_length):
        data[xor_target + i] ^= data[xor_flag + 4 + i]

# part_2：offset 和 length 存在 0x50/0x54
part_2_offset = dword(data, 0x50)
part_2_len = dword(data, 0x54)
part_2 = data[0x60 + part_2_offset : 0x60 + part_2_offset + part_2_len]

# part_3：指针在 0x58，实际数据在指针+0x20 处
var_a1 = 0x60 + dword(data, 0x58)
part_3_len = dword(data, var_a1 + 4)
part_3 = data[var_a1 + 0x20 : var_a1 + 0x20 + part_3_len]
```

#### 密钥计算

```python
AES_KEY = MD5(part_1 + part_2 + part_3 + GLOBAL_CERT)
```

`GLOBAL_CERT` 是 PyArmor 内置的 RSA 公钥（DER 格式，270 字节），所有 PyArmor 版本相同：
```
30 82 01 0a 02 82 01 01 00 bf 65 30 f3 bd 67 e7 ...
```

#### BCC 段解析

```python
# BCC 架构 ID 映射
arch_map = {0x2001: "win-x64", 0x2003: "linux-x64", 0x3002: "darwin-arm64"}

# 每 16 字节一个段描述符
while True:
    seg_offset = dword(bcc_decrypted, 0)
    seg_length = dword(bcc_decrypted, 4)
    arch_id    = dword(bcc_decrypted, 8)
    next_seg   = dword(bcc_decrypted, 12)
    # seg_offset 指向 ELF 数据在 bcc_decrypted 中的位置
    elf_data = bcc_decrypted[seg_offset : seg_offset + seg_length]
    # next_seg == 0 表示结束
```

#### 检测逻辑（detect.py）

- 在文件中搜索 `b"PY0"` 开头的加密数据块
- 验证条件：长度>64, bytes[2:8] 全是 ASCII 数字, bytes[9]==3
- 支持源码文件（.py 含硬编码 bytes）、二进制文件、Nuitka 包
- 跳过 `__pycache__`、`site-packages`、含 `.no1shot` 标记的目录

#### Trial 模式默认密钥

序列号 `"000000"` 为试用版，part_2 是固定的 RSA 公钥（较短），part_3 含产品标识 `"i.non-profits"`。试用版密钥可直接硬编码计算。

#### 特殊情况处理

- **UPX 加壳**：检测到 `UPX!` + `UPX0` 提示用户先 `upx -d` 解壳
- **外部密钥 .pyarmor.ikey**：data[0x5C] bit0=1 时需要外部密钥，当前不支持
- **混合字符串加密 nonce**：`part_3[:12]` 作为字符串混淆的 AES nonce

### 编译 pyarmor-1shot

```bash
cd /tmp/Pyarmor-Static-Unpack-1shot
mkdir build && cd build
cmake ../pycdc
cmake --build .
# 产出 pyarmor-1shot 二进制，复制到 oneshot/ 目录
cp pyarmor-1shot ../oneshot/
```

## 流水线

```
target.exe
  ├─ pyinstxtractor                    → main.pyc, pyarmor_runtime.pyd
  ├─ 1shot (Pyarmor-Static-Unpack)     → AES key + main.pyc.1shot.das
  ├─ decrypt_gcm.py (用推导的密钥)      → main.pyc.dec.elf (BCC 原生码)
  ├─ parse_das.py                      → das_funcs.json (每函数 qualname + co_consts)
  ├─ map_funcs.py                      → func_map.json (ELF偏移 ↔ 函数名 ↔ 常量)
  ├─ fulllift.py                       → RECONSTRUCTED.txt (全量带名 opcode 流)
  └─ structure.py                      → 控制流折叠输出
```

## 解密技术细节

### 密钥派生（纯静态，无需运行样本）

```
AES-128 key = MD5(part1 || part2 || part3 || RSA_pubkey)
```

- `part1`：`pyarmor_runtime.pyd` 数据段固定偏移处取 N 字节
- `part2`：同上，另一偏移
- `part3`：数据段中按字节 XOR 编码的片段，静态解码后取出
- `RSA_pubkey`：pyd 中内置的 RSA 公钥（固定，不随样本变化）
- 三段偏移由 `1shot` 工具自动定位（基于 pyd 中的交叉引用模式）

### 密文结构（传入 `__pyarmor__` 的 bytes）

```
offset  0: magic
offset 20: protection_type (8=普通, 9=BCC)
offset 28:32: ciphertext_start
offset 36:40 + 44:52: GCM IV（分段存放，拼接为12字节）
```

### AES-GCM 解密

```python
from Crypto.Cipher import AES

# 不校验 tag（等价 AES-CTR）
cipher = AES.new(key_16bytes, AES.MODE_GCM, nonce=iv_12bytes)
plaintext = cipher.decrypt(ciphertext)  # 忽略 tag 校验
```

### BCC 双块解密（protection_type == 9）

密文包含两个连续 GCM 加密块：

1. **块 1**：魔改头部的 x86-64 ELF — 原生编译的 Python 函数体
2. **块 2**：Python stub 模块 — 包含类定义、import、全局常量、函数签名壳

两块分别解密，块间边界由密文内长度字段划分。ELF 头部被魔改（标准加载器拒绝），按平坦二进制加载即可。

### stub 模块结构

解密后的 stub 是一个合法 `.pyc`（可用 pycdc 反编译），其中每个 BCC 函数体被替换为：
```python
def func_name(args):
    __assert_bcc__ = None
    return '__pyarmor_bcc_XXXXX__'(args)
```
真实逻辑在 ELF 块中。

## BCC 原生码结构

### ftable（函数指针表）

运行时由 PyArmor 填充，基址存于 ELF 数据段固定地址。所有 Python 操作经 `call [ftable+offset]` 间接调用。

定位方法：搜索 `mov reg, [固定地址]; call [reg+offset]` 模式。

### Python 3.13 ftable offset → 语义映射

```
+0x20 BINARY_OP      +0x28 BUILD_COLL     +0x30 CALL           +0x38 异常检查
+0x40 COMPARE        +0x50 FETCH_EXC      +0x60 LOAD/STORE_GLOBAL
+0x70 FOR_ITER       +0x88 异常信息       +0x98 UNPACK         +0xa8 MAKE_FUNC
+0x108 CELL_GET      +0x110 CELL_NEW      +0x118 CELL_SET      +0x120 ERR_CLEAR
+0x128 ERR_OCCURRED  +0x130 ERR_SET       +0x138 GET_GLOBALS    +0x140 IMPORT
+0x148 IMPORT_FROM   +0x150 LIST_APPEND   +0x158 BUILD_LIST     +0x180 LOAD_ATTR
+0x188 GET_ITEM      +0x190 GET_ITER      +0x198 IS_TRUE        +0x1a0 STORE_ATTR
+0x1a8 STORE_ITEM    +0x1b0 SET_ADD       +0x1c8 TUPLE_ITEM
```

### 常量引用

每个 BCC 函数首参为 `co_consts` 元组，取最后一个元素作为「名字元组」：
```
mov reg, [const_tuple_base + 0x18 + 8*k]  →  LOAD const[k]
```

### 函数表（PyMethodDef 数组）

位于 ELF 数据段，每项 4 个 qword：
```
[name_ptr, func_ptr, 1, 0]
```
- `name_ptr` → 字符串 `bcc_<源码行号>`
- `func_ptr` → 函数在 ELF 内的偏移

定位：扫描指向第一个 `bcc_<num>` 字符串的指针。

## 寄存器状态机提升

核心消歧逻辑——追踪每个寄存器的语义标签：

| 标签 | 含义 | 来源 |
|------|------|------|
| `ft` | ftable 指针 | `mov reg, [固定地址]` |
| `ct` | 常量元组指针 | `mov reg, [base + N*8 + 0x10]` |
| `ty` | 对象类型 (ob_type) | `mov reg, [obj + 8]` |
| `fp` | 缓存的 ftable 槽 | `mov reg, [ft + offset]` |
| `o` | 普通 Python 对象 | 其他 |

**关键消歧**：`call [reg+0x30]`
- `reg` 标签为 `ft` → **CALL**（Python 函数调用）
- `reg` 标签为 `ty` → **tp_dealloc**（引用计数噪声，丢弃）

### 噪声过滤

以下指令模式为内联引用计数宏，全部丢弃：
- `cmp eax, 0xBFFFFFFF; ja` — immortal 对象检查
- `add eax, ±1; mov [r], eax; jne` — INCREF/DECREF
- `call [ty+0x30]` — tp_dealloc

## 函数映射对齐

```
ELF 函数表: [(line_93, 0x180), (line_100, 0x930), ...]  — 按行号升序
.das BCC 函数: [_exe_dir, _icon_path, ...]              — 按定义顺序
```

对齐步骤：
1. 从 .das 提取所有 `is_bcc=True` 的函数
2. 过滤掉嵌套函数（`.<locals>.` 或生成名）
3. 两侧数量精确相等，按序一一对应
4. 每个原生函数获得：真实函数名 + co_consts 常量表

## 控制流恢复

1. 取基本块图（radare2 `afbj`）
2. 对每个块执行提升，标记有语义 op 的块
3. 纯噪声块（无语义 op）沿 fail/jump 边短路折叠
4. 余下语义块构成真实 CFG
5. `IS_TRUE`/`COMPARE` 驱动的条件分支 → `if/else`
6. 回边 → 循环

典型压缩比：169 blocks → 33 semantic blocks（_exe_dir 函数实例）

## 工具位置

项目目录：`~/Downloads/bcc-lift/`

| 文件 | 用途 |
|------|------|
| `parse_das.py` | .das → das_funcs.json（有序常量） |
| `map_funcs.py` | ELF 函数表 → func_map.json |
| `fulllift.py` | 全量提升 → RECONSTRUCTED.txt |
| `structure.py` | 单函数控制流折叠 |
| `bcc_decompile.py` | 单函数交互式反编译 |

## 使用步骤

```bash
# 1. 编辑 parse_das.py 顶部 DAS 路径
python3 parse_das.py          # → /tmp/das_funcs.json

# 2. 编辑 map_funcs.py 顶部 ELF 路径和函数表偏移 TBL
python3 map_funcs.py          # → /tmp/func_map.json

# 3. 编辑 fulllift.py 顶部 ELF 路径
python3 fulllift.py           # → /tmp/RECONSTRUCTED.txt

# 4. 单函数控制流分析
python3 structure.py 0x180 'const0,const1,...'
```

## 从 opcode 流还原源码的方法

1. **读 consts** — 常量表直接给出函数引用的所有字符串/名字
2. **识别 API 调用链** — `GLOBAL x` + `LOAD attr` + `CALL` = `x.attr(...)`
3. **条件分支** — `IS_TRUE` 后的 CFG 分叉 = `if/else`
4. **循环** — CFG 回边 + `FOR_ITER`/`GET_ITER` = `for` 循环
5. **异常处理** — `FETCH_EXC` + `ERR_OCCURRED` + `ERR_CLEAR` = `try/except`
6. **全局常量提取** — stub 模块的模块级字节码含硬编码 URL、密钥等

## 已知局限

- ftable 布局随 Python/PyArmor 版本变化，需逐版本 profile
- 表达式重组（栈重建）和结构化语法输出未完成
- 闭包函数常量表为空（由外层运行时传入），无法静态还原
- `.pyarmor.ikey` 外部密钥、硬件绑定变体需额外处理
- 局部变量名完全丢失（BCC 编译后不保留）
