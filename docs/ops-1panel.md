# 1Panel 批量建站(运维)

后台「运维 → 面板设置 / 批量建站」:把一批域名(最多 100 个)在 1Panel 上逐个做成 HTTPS 反代网站。
每个域名三步:申请**只含它自己**的证书 → 建反代网站并绑定证书、开 HTTPS → 真的做一次 TLS 握手,确认出示的就是这张证书。
实现照搬 rust-tw 已在 1Panel v2.5.1 上验证过的那一套(规则见下文)。

只有**系统所有者**(`owner`)看得到:权限点 `ops:manage` 在 `OWNER_ONLY` 里,超管拿不到,也授不出去。

## 第一次使用

1. **服务端配主密钥** `OPS_SECRET_KEY`(32 字节,标准 base64):

   ```bash
   openssl rand -base64 32
   ```

   面板 API 密钥用它加密后存进 `ops` 库。不配也能启动,只是设置页显示「未启用」,存不了 / 用不了面板密钥。
   生产部署不用手配:`.env.prod` 模板里是 `OPS_SECRET_KEY={{random_base64:32}}`,baserust-stack 的 `scripts/prod/init.sh`
   生成时换成随机值;老的 `.env.prod` 没有这一行,本机 `./scripts/prod/init.sh --add-missing` 补上再重新打包部署。
   compose 里只有 app 容器拿得到它(idm 等清空)。主密钥之外的一切(面板地址、API 密钥……)都在后台页面里填。
   **换了它,就要到「面板设置」把面板密钥重新填一次。** 填了但格式不对,后端启动失败。
2. **配 ops 库**(`OPS_DB_HOST` 等,和系统监控共用)并跑迁移 `just migrate-ops`。不配的话设置和批次只在进程内存里,重启就没了
   (执行到一半的批次也接不上)。
3. **在 1Panel 里新建一把 API 密钥**(「面板设置 → API 接口」,v2.5 起可以有多把;给基座单独建一把,别和别的系统共用):
   - IP 白名单填后端访问面板时的**来源 IP**:后端在容器里时是 app 容器自己的地址(compose 网络里的,如 `172.19.0.4`),
     容器重建后可能变,面板接受网段时写整个 compose 网络的网段(`docker network inspect <项目名>_default` 里的 Subnet)更稳。
     本机开发(后端直接跑在宿主上)才是 `127.0.0.1`。不确定就先保存一次、点「测试连接」,再看面板日志里被拒绝的那个 IP。
   - 签名有效期保持默认(10 分钟)即可;过期时间按需要设。
4. 后台「运维 → 面板设置」:

   | 项 | 填什么 |
   |---|---|
   | 面板地址 | 面板的访问地址,可以整段粘贴浏览器地址栏(安全入口那段路径会去掉)。面板和基座在同一台服务器上(生产常见)时填 `https://host.docker.internal:<面板端口>`:app 在容器里,容器里的 `127.0.0.1` 是容器自己;生产 compose 给 app 配了 `host.docker.internal:host-gateway`,这个名字指向宿主 |
   | 面板证书 | 面板开了 SSL、地址写 `https://` 时才出现:点「读取证书」,和浏览器里看到的指纹核对一致再点「信任这张证书」。之后只认这一张,**没有「跳过校验」** |
   | API 密钥 | 上一步那把。只能写入,永远不会回显;留空保存 = 沿用存着的那把 |
   | HTTPS 检测主机 | 跑着 OpenResty 的那台机器,留空 = 面板地址的主机 |
   | ACME 账户邮箱 | 留空 = 面板里最早建的 Let's Encrypt 账户;本机测试填测试机构账户的邮箱 |
   | 允许的反代地址 | 一行一个,批量建站只能反代到这里列出的地址 |

5. 点「测试连接」:会确认 OpenResty 在运行、找得到 ACME 账户和网站分组。显示「连接正常」再去建站。

## 批量建站的规则

- **先预览,再提交。** 预览逐个域名列出现状和要做的事:会删除重建的网站标红,确认框里再说一遍。
  提交时如果面板现状和预览时不一样(预览指纹对不上),直接拒绝,重新预览。
- **一个域名失败只影响它自己。**
- **新的先就位,再动旧的。** 新证书签不下来就撤掉新记录,旧网站和旧证书不动。
- **以域名为单位替换。** 旧网站只挂这一个域名 → 整站删掉重建(目录里的文件也没了);还挂着别的域名 → 只把它摘出来
  (主域名被摘走时,旧站改名成剩下的第一个域名)。新网站目录名被占用时加 `-2`、`-3`。
- **合并证书最后判断。** 一张证书含多个域名时,整批结束后其中每个域名都有了独立网站和证书才删它,否则保留并在说明里写明原因。
- **沿用已有证书**:勾上后已有可用证书的域名只建网站,不重新申请(重跑时用,别白用签发额度)。
- **后台执行、挺过重启**(配了 ops 库时):提交后由收下它的那个 app 进程执行;每 15 秒报一次心跳,执行方 45 秒没续上就自己停手,
  60 秒没心跳的批次标成「已中断」,每个域名写明停在哪一步。同一时间只跑一批(部分唯一索引兜底)。

Let's Encrypt 对同一域名每小时最多 5 次失败、每周最多 5 张证书;域名要先解析过来再提交。

## 域名走 Cloudflare CDN

域名在 Cloudflare 开了代理(橙色云朵)时,建站表单勾上「走 Cloudflare CDN」。设计见 stack 仓库
`docs/superpowers/specs/2026-12-18-ops-cloudflare-cdn-design.md`。

**准备一次:**

1. 在 Cloudflare「My Profile → API Tokens」新建一个 Token,权限 **Zone → Zone → Read**、**Zone → DNS → Edit**,
   范围选这些域名所在的 zone。
2. 后台「运维 → 面板设置」填「Cloudflare API Token」保存(和面板密钥一样用 `OPS_SECRET_KEY` 加密存库,我们的接口只写不读),
   点「测试连接」会顺带向 Cloudflare 校验它。
   **注意:Token 也会以明文存进 1Panel 的 DNS 账户**(面板签证书、续期都要用它),能登录面板的人在「证书 → DNS 账户」
   里看得到。所以权限只给上面两项、范围只选相关的 zone。
   换 Token 时:保存设置会顺手把面板里已有的 `batch-sites-cloudflare` 账户换成新 Token(面板连不上就等下一次提交走 CDN 的批次时再换)。
   面板续期证书用的是账户里存的那个,旧 Token 作废后账户没换过来,续期会失败。
3. 在 Cloudflare 上把域名加好、开代理;**SSL/TLS 模式设成 Full (strict)**(源站有 Let's Encrypt 签的正式证书)。
   这个工具**不动** Cloudflare 上的任何设置。

**勾了之后,一批里每个域名多出的事:**

| 步骤 | 做什么 |
|---|---|
| 提交时 | 在 1Panel 里建(或更新)名为 `batch-sites-cloudflare` 的 CloudFlare 类型 DNS 账户,授权是当前的 Token。预览只读,不建 |
| 证书 | 改用 **DNS 验证**(`provider: dnsAccount`):不受 Cloudflare 代理、跳转、5 秒盾、WAF 影响,域名还没解析过来也能签 |
| 网站建好后 | 打开网站的「获取真实 IP」:来源 = Cloudflare 公布的节点 IP 段(每批开始时从 `api.cloudflare.com/client/v4/ips` 取),请求头 `CF-Connecting-IP`。开不了算这个域名失败 |
| 实测 | 源站照旧直连「HTTPS 检测主机」握手;通过后再像访客一样经 Cloudflare 打开 `https://<域名>/`,要求有 `cf-ray` 头、不是 520–530。**没通过不算失败**,结果表「CDN」列记「未验证」并写原因(多半是还没开代理、DNS 没生效,或 SSL 模式不对) |

- 之前用 HTTP 验证没签下来的旧证书记录,走 CDN 的批次不会重试它,而是新申请一张 DNS 验证的。
- 后端按 `TRUSTED_PROXY_HOPS` 取访客 IP 的做法不用改:真实 IP 在 OpenResty 那一层就还原了。

**没有端到端验证过的部分:** 本机没有真实的 Cloudflare 域名,DNS 验证签证书、经 Cloudflare 实测只在假面板 / 假接口上测过
(请求体对照 1Panel v2.5.1 源码核对)。第一次在真实域名上用时,挑一两个域名先跑一批,确认证书签得下来、结果表「CDN」列是「访问正常」。

## 安全

- 面板密钥等于那台服务器的控制权:AES-256-GCM 加密存库(12 字节 nonce + 密文),主密钥只在环境变量里;任何接口、日志都不回传它。
- 1Panel 客户端不跟随跳转(签名头会被带到别的主机)、不走代理,连接 10 秒 / 请求 120 秒超时。
- 面板自签证书只认用户核对过的那一张(SHA-256 指纹);读证书时只握手,不发任何请求、不交出密钥。
- 反代地址必须在白名单里(面板会把它原样写进 nginx 配置)。
- 操作记录(设置的修改人、批次的提交人)同时存账号 id 和账号名,不设外键:记录要比账号活得久。

## 本机实测(没有域名时)

用 Let's Encrypt 官方的测试签发机构 Pebble 代替真的 Let's Encrypt,测试域名用 `*.localhost`。搭法见 rust-tw 仓库的
`scripts/1panel-batch-site/lab/README.md`(面板 `moelin/1panel:v2.5.1` + `pebble` + `pebble-challtestsrv`)。在那套环境里:

- 「ACME 账户邮箱」填测试账户的邮箱(那套环境里是 `test@lab.local`);
- 「HTTPS 检测主机」填 OpenResty 所在的宿主(后端在宿主上跑就是 `127.0.0.1`);
- API 密钥的白名单填 `172.17.0.1` 和 `10.30.50.1`(面板接入测试网络后,外部请求的来源 IP 是这两个 Docker 内部网关之一)。

### 2026-12-18 在本机跑过的完整实测

不碰任何现有面板,另起一套独立环境(Docker Desktop / Windows):

1. 自建网络 `10.31.60.0/24`;起 `moelin/1panel:v2.5.1`(环境变量 `USERNAME` / `PASSWORD` / `ENTRANCE` / `BASE_DIR` 设自己的账号和数据卷,
   挂 `/var/run/docker.sock`),经它的接口装 OpenResty(安装名和容器名都换掉,避免和已有的 `openresty` compose 项目撞上;
   本机 80/443 已被占用,所以用 18080 / 18443);
2. 起 `pebble`(`httpPort` / `tlsPort` 改成 18080 / 18443)和 `pebble-challtestsrv`(把所有域名解析到网关 `10.31.60.1`),
   面板信任 Pebble 根证书,在面板里建一个指向 `https://pebble:14000/dir` 的 ACME 账户;
3. 面板里新建 API 密钥,白名单只填后端容器的固定 IP;
4. 后端必须跑在容器里(Windows 主机连不到 Docker 虚拟机里 host 网络的 OpenResty):用 `rust:1.100-bookworm` 挂本机 cargo 缓存离线编译,
   接到同一个网络,面板地址填面板容器的 IP,HTTPS 检测主机填网关 `10.31.60.1`,ops 库连一个独立的 PG。

跑过的场景:新建(证书新签、网站新建、TLS 实测通过)→ 再跑一次(预览标出删除重建,证书和网站都替换)→ 勾「沿用已有证书」(证书沿用、网站重建)→
一个被签发机构拒绝的域名只让它自己失败 → 执行中 `docker restart` 后端(批次立刻标「已中断」,每个域名写明停在哪一步)→
执行中 `docker kill` 后端(60 秒没心跳后由维护任务标「已中断」)→ 之后照常能提交新批次。

### 2026-12-18 在用户现成面板 `cert-demo-1panel` 上的实测

另外在用户已有的 `cert-demo-1panel`(接入 `1panel-lab` 网络、Pebble 签发)上单独建了一把 `baserust-stack ops`
API 密钥(白名单只放后端容器 IP),把上面同一批场景跑了一遍:新建 / 替换 / 沿用 / 一个被策略拒绝的域名只它自己失败,
都符合预期;收尾时删掉了测试网站、证书和临时 ACME 账户,吊销了那把密钥,用户原有的网站 / 证书 / 密钥一概没动。

这轮实测暴露并修掉了一个缺陷:**换了 ACME 账户后,不要去重试旧账户下没签下来的记录**。原来只按「没签下来」判断要不要
重试(`CertificateChange::Retry` + `reapply_certificate`),而重新申请沿用记录原来的账户。旧账户失效(比如 Pebble 重启后
账户没了)时换成新账户,旧的失败记录重试也只会一直失败。现在证书模型带上 `acme_account_id`,预览和执行都只重试
**当前账户**下的失败记录,别的账户下的记录等新证书签下来后按常规清掉——用现在的账户新申请一张。

## 代码在哪

| 部分 | 位置 |
|---|---|
| 领域类型、用例、端口、内存实现 | `crates/core/src/features/ops/`(测试 `crates/core/tests/ops_*.rs`,含假面板) |
| 1Panel 客户端、TLS 校验与实测、加密、PG 仓储、HTTP | `src/features/ops/adapters/` |
| 装配、后台执行器 | `src/app/ops.rs`(`runtime.rs` 里经 `Supervisor` 起) |
| 表 | `migrations/ops/0003_site_hosting.up.sql` |
| 测试 | `tests/http_ops.rs`(黑盒)、`tests/ops_*.rs`(适配器)、`tests/ops_repo_conformance.rs`(内存 ↔ PG) |
| 前端 | basereact `src/business/ops/`、`src/routes/admin/_shell/{panel-settings,site-batches}.tsx` |
