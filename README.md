# HDU-KillCourse

>本项目 Fork 自 [cr4n5/HDU-KillCourse](https://github.com/cr4n5/HDU-KillCourse)，针对原项目存在的未鉴权 Web 配置接口、明文凭据存储/日志输出与不安全邮件传输等安全问题进行了修复。
>
>本项目仅供学习和研究使用请于24小时内删除。使用本项目所产生的任何后果由使用者自行承担。在使用本项目之前，请确保您已充分了解相关法律法规，并确保您的行为符合所在国家或地区的法律要求。未经授权的情况下，请勿将本项目用于商业用途或其他非法用途。转载使用请标明出处。

- <img src="./Doc/img/香草蛋糕.jpg" width="100" height="100" alt="huohuo">

`杭电 抢课×选课√`

## 简介

- 支持主修，选修，体育课程，特殊课程
- 支持蹲课

## 安全改进（相对上游版本）

- **Web 配置服务隔离与鉴权：** 仅绑定本机回环地址 `127.0.0.1`（不再监听 `0.0.0.0`），启动时生成一次性随机访问令牌，经验证后颁发 `HttpOnly; SameSite=Strict` 会话 Cookie，并校验 `Host`、`Origin`/`Referer` 与 `X-Requested-With` 防护 DNS 重绑定和 CSRF；`/getConfig` 不再回传已保存的明文密码与 Cookie；用户在终端按回车进入运行阶段后立即关闭 Web 服务。
- **凭据加密存储与日志脱敏：** `config.json` 中的统一身份认证密码、教务系统密码、SMTP 授权码及 Cookie 自动使用 AES-256-GCM 加密存储（`enc:v1:` 前缀），主密钥保存于用户配置目录 `HDU-KillCourse/master.key`（Windows 下经 DPAPI 绑定当前系统账户，其他平台权限 `0600`），并支持旧版明文配置自动迁移；控制台与日志文件中的密码、Cookie、请求令牌均已脱敏，相关配置与日志文件权限收紧为 `0600`/`0700`。
- **Web 前端与邮件传输加固：** Web 表单密码与 Cookie 改为掩码输入并消除课程列表 DOM 注入风险；SMTP 邮件提醒移除 `InsecureSkipVerify: true`，默认改用 `465` 端口 TLS（支持 `host:port` 指定端口）并强制校验证书（最低 TLS 1.2）。

> [!TIP]
>
> If you are good at using it, you'll discover some pleasant surprises.

## 环境

Go 1.23

## 使用

1. 下载或编译可执行文件

- 若本 Fork 发布了构建产物，可在 [Releases](https://github.com/LuoDiary/HDU-KillCourse/releases) 下载对应系统的可执行文件（请勿从存在漏洞的旧版来源下载）；或直接从源码编译：

```shell
go build ./cmd/HDU-KillCourse
```

Windows 下也可指定输出文件名：

```shell
go build -o HDU-KillCourse.exe ./cmd/HDU-KillCourse
```

运行单元测试验证安全模块：

```shell
go test ./...
```

2. 修改配置

`Web编辑配置` :star: `推荐`

- 执行可执行文件
- 访问终端输出的本地带令牌链接（例如 `http://127.0.0.1:6688/?token=...` ，仅绑定本机并校验一次性令牌），即可进入配置页面；按回车继续运行后 Web 服务会自动关闭。
- 保存配置后，账号密码、Cookie 与邮箱授权码会在 `config.json` 中以 `enc:v1:` 格式加密存储；再次打开 Web 编辑页时不会回显已保存的密码/Cookie，留空即可保持原值。

![Web编辑配置](./Doc/img/webEdit.png)

`手动编辑配置`

- 下载 [config.example.json](./config.example.json) 文件，修改对应内容（注意标准 JSON 不支持注释与末尾多余逗号，以下注释仅作字段说明）。
- 配置名更改为 `config.json`；首次启动读取到明文密码时，程序会自动将其加密回写到 `config.json`（由于主密钥绑定本机用户，请勿直接将加密后的 `config.json` 复制到其他电脑/账户使用）。

```jsonc
{
    "cas_login": {
        "username": "2201xxxx",//杭电统一身份认证账号密码
        "password": "xxxxxxxx",
        "dingDingQrLoginEnabled": "0",//置1使用钉钉扫码登录   默认使用账号密码登录
        "level": "0" //优先级
    },
    "newjw_login": {
        "username": "2201xxxx",//正方教务系统账号密码
        "password": "xxxxxxxx",
        "level": "1" //优先级
    }, // 0<1 所以优先使用cas登录 所以0比1大 数学天才
    "user_agent": "", //请求头中的浏览器标识，为空即随机生成
    "cookies": { //若 JSESSIONID为空 或 route为空 或 enabled为0，则将不会使用cookies登录
        "JSESSIONID": "",// 每次登录cookie参数都会自动更新
        "route": "",
        "enabled": "1"//如若长时间未使用执行出错，值置为0启动程序重启大法
    },
    "time": {
        "XueNian": "2024",//所选课程所在的学年学期，如2024-2025-1即填写2024与1
        "XueQi": "1"
    },
    //课程教学班名称，如(2024-2025-1)-C2092011-01
    //课程按顺序执行
    "course" : {
        "(2024-2025-1)-C2092011-01" : "1",//1为选课，0为退课
        "(2024-2025-1)-T1300019-04" : "1",
        "(2024-2025-1)-T1300019-05" : "1",
        "(2024-2025-1)-B2700380-02" : "0",
        "(2024-2025-1)-C2892008-02" : "1",
        "(2024-2025-1)-W0001321-06" : "0"
    },
    "wait_course": {
        "interval": 60, //查询课程间隔时间，单位秒
        "enabled": "0" //是否开启蹲课，开启后不再进行定时退选课,将蹲选课程列表中打勾的课程,若有余量立即选课
    }, 
    "smtp_email": { //邮件通知，开启后将会在蹲选课成功后发送邮件通知
        "host": "smtp.qq.com", //smtp服务器，默认使用465端口TLS，也可填 host:port（如 smtp.qq.com:587）
        "username": "...@qq.com", //发送邮件的邮箱
        "password": "xxxxxxxx", //发送邮件的邮箱授权码
        "to": "...@qq.com", //接收邮件的邮箱
        "enabled": "0" //是否开启邮件通知
    },
    "start_time": "2024-07-25 12:00:00"//程序开始时间
}
```

3. 选课

- 选课之前，<a href='https://github.com/cr4n5/HDU-course_list'>任务落实课程导出（已合并在此项目中，获取课程信息后会在本目录生成Excel）</a>，排好课表，获取课程教学班名称

> [!NOTE]
>
> 需在任务落实查询开放后，并在选课之前执行一次可执行文件获取课程信息，第一次获取时间较长

> [!CAUTION]
>
> 执行期间请勿在他处登录教务系统，如要登录，请将浏览器与配置Cookies同步

- 保证`可执行文件`、`config.json`、`course.json`在同一级目录下，于开始前几分钟执行可执行文件即可

## 协议

[Apache License 2.0](./LICENSE)
