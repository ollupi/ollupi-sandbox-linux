# ollupi-sandbox-linux

供 Ollupi 在单个 Linux 任务目录里执行文件操作和命令的独立 Go runner。每个评测容器启动一个进程，使用已有的工作区 HTTP 和 WebSocket 协议。默认构建的工具命令在独立子进程中应用 [Landlock](https://docs.kernel.org/userspace-api/landlock.html) 和 [seccomp](https://docs.kernel.org/userspace-api/seccomp_filter.html)。不依赖 Ollupi 主仓库，也不链接 harnessbox。

## 构建与测试

需要 Go 1.26+，目标是 Linux amd64 或 arm64。运行环境需要挂载 /proc，启用 Landlock ABI 3 或更新版本，并允许安装 seccomp 过滤器。启动时用独立子进程检查策略，失败就退出。

```sh
CGO_ENABLED=0 go build -o ollupi-sandbox-linux .
CGO_ENABLED=0 go test -v ./...
```

在 macOS 上可以交叉编译，再用 Docker 运行 Linux 测试。选择与 Docker 主机一致的架构。

```sh
mkdir -p build
arch=$(docker version -f '{{.Server.Arch}}')
CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -o build/ollupi-sandbox-linux .
CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go test -c -o build/runner.test
docker run --rm --network=none --pids-limit=128 --memory=384m --user=12345:12345 \
  -v "$PWD/build:/runner:ro" python:3.12-slim /runner/runner.test -test.v
```

## 本机试用

在一次性 Linux 容器里使用独立的非特权用户。工作目录应只含任务文件，避免放入密钥、宿主机目录挂载或指向私有文件的硬链接。示例依赖 openssl 和 curl。

```sh
work=$(mktemp -d)
export OLLUPI_SANDBOX_TOKEN=$(openssl rand -hex 32)
./ollupi-sandbox-linux -root "$work" -port 59192 &
runner=$!
trap 'kill "$runner" 2>/dev/null || true' EXIT
url=http://127.0.0.1:59192
curl --retry 5 --retry-connrefused -fsS -H "Authorization: Bearer $OLLUPI_SANDBOX_TOKEN" "$url/health"
curl -fsS -H "Authorization: Bearer $OLLUPI_SANDBOX_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"User":"eval","ID":"one","Command":{"Program":"sh","Args":["-c","echo ok > result; cat result"],"Timeout":5000000000}}' \
  "$url/v1/workspaces/run"
```

默认监听 127.0.0.1 的随机端口，在 stdout 打印一行 URL。令牌为 32 个随机字节的小写十六进制编码，所有接口都校验 Bearer 令牌。第一个工作区请求绑定 User 和 ID，后续请求必须匹配。close 只结束客户端使用，不删除任务数据。使用 -supervised 启动时，父进程关闭 stdin 后 runner 退出，并取消执行中的命令。

## Ollupi Eval

在引擎仓库运行以下命令。Harbor 会把两个二进制文件放在同一任务容器里。Linux Eval 自动生成短期令牌并启动 runner，验证程序仍从原任务目录读取结果。

```sh
export OLLUPI_SANDBOX_LINUX_SRC=/absolute/path/to/ollupi-sandbox-linux
ARCHES=arm64 sh eval/build.sh
```

独立运行 Linux Eval 时，默认在 agent 同目录查找 ollupi-sandbox-linux，也可以通过 OLLUPI_LINUX_SANDBOX_BIN 指定绝对路径。没有 runner 时直接报错。

## 受信任的一次性 Docker 评测

生产环境和普通评测使用默认构建。运行 Ollupi Eval 时显式设置 `OLLUPI_EVAL_PROFILE=container` 才会构建带 `harbor` 标签的专用 runner 并传入 `-harbor-container`。该选项要求 `-supervised`、Docker 容器标记和无 Docker 套接字。默认构建不提供该选项。HTTP 请求无法开关模式。

在这种模式中，命令按容器用户权限运行，隔离由 Docker 提供。命令可按容器网络策略访问网络、写入用户有权写入的系统目录，并将后台服务留到判分阶段。文件 API 仍限定在任务目录。服务应重定向标准流，判分后销毁容器。命令超时仍会清理进程组。使用临时凭据，模型客户端与命令位于同一容器。仅用于受信任的任务和镜像，禁止特权容器、宿主机命名空间、敏感挂载和宿主机凭据。启动检查不能代替部署方核实这些条件。

可用 `go test -tags harbor -c -o build/runner.test` 构建额外测试，在上面的一次性 Docker 环境中运行。

## 默认执行边界

- 文件 API 使用 Go [os.Root](https://pkg.go.dev/os#Root) 在任务目录内打开文件，写入用临时文件和重命名。命令启动前用已打开的目录描述符确定授权目录和工作目录。只接受整个任务目录作为命令写入范围。
- 允许读取和执行 /usr、/bin、/sbin、/lib、/lib64 下的系统工具，允许读取动态库缓存、时区和随机源，允许访问 /dev/null。命令从干净环境启动，HOME 和 TMPDIR 指向任务目录。默认拒绝新建网络套接字、提权、挂载、创建命名空间和切换进程组。模型连接由外部 agent 单独建立。
- /v1/workspaces/ 支持 open、close、stat、readDir、openFile、writeFile、directory、canonical、check、checkRead、checkWrite、makeDir、folder、same、move、trash、executable、run 和 WebSocket start。trash 移到任务目录内的 .trash。没有交互终端、全权限命令或远程仓库克隆。
- 最多同时处理 16 个工作区请求，普通请求体上限 16 MiB。Timeout 以纳秒计，缺省和上限为 30 分钟。run 的标准输出、错误输出各保留最多 1 MiB，超出时保留首尾并在中间插入省略标记，同时设置 Truncated。主命令退出或取消时清理整个命令进程组，后台进程不能跨命令保留。
- 部署仍须使用独立容器或 VM 限制进程、内存、CPU 和磁盘。策略不隐藏全部路径元数据，不提供独立 PID 或挂载命名空间。勿把共享宿主机或多租户数据直接交给这个任务 runner。依赖外网、修改系统目录或启动持久服务的题目，应分别验证兼容性。

## 选型记录

2026-12-18 初版采用 Landlock 和 seccomp，在已有任务容器内限制命令，无需嵌套容器或新用户命名空间。下表保留初始方案对比。

## 隔离方案对比（建仓时的笔记）

| 方案 | 隔离强度 | 需要 root | 内核要求 | 复杂度 | 特点 |
|---|---|---|---|---|---|
| **Landlock** | 文件系统访问控制 | 否 | 5.13+（5.12 引入，功能持续增强，6.x 更完善） | 低 | 进程自我限制文件访问，可叠加、不可解除；配合 `seccomp` 是当前无 root 场景的主流路线 |
| **seccomp-bpf** | 系统调用过滤 | 否 | 3.5+ | 中 | 限制能调用哪些 syscall；不管文件/网络，需与其他机制组合；写错规则容易误伤或被绕过 |
| **namespace（mount/pid/net/user…）** | 视图隔离 | user namespace 可无 root | 3.8+（user ns 3.8+，多数发行版已开） | 高 | 类容器隔离；`CLONE_NEWUSER` 映射后子视图内是 root；单独用不够，需要搭配 uid 映射、pivot_root 等 |
| **bubblewrap (bwrap)** | 组合封装 | 否（依赖 setuid 版或 user ns） | user ns 即可 | 低 | 把 namespace + bind mount + seccomp 打包好的成熟工具，Flatpak 在用；自己只做配置和管理层 |
| **gVisor / Kata / 完整容器** | 强（独立内核或用户态内核） | 通常需要 | 较高 | 高 | 逃逸面最小，但资源开销和部署复杂度大，适合多租户不可信代码 |
| **macOS 类比：Seatbelt** | — | — | — | — | 仅作参考，本仓库只针对 Linux |

### 常见组合

- **无 root、单进程命令级沙箱**（如 agent 执行 shell 命令）：
  `user namespace + mount namespace`（隐藏宿主文件系统）+ `Landlock`（限制工作目录外读写）+ `seccomp`（屏蔽危险 syscall）+ `rlimit/cgroup`（限制资源）。这是目前无 root 场景最实用的组合，Flatpak / Chromium 走的类似路线。
- **最省事**：直接封装 `bubblewrap`，自己实现策略生成（哪些路径只读、断网、限制进程数）。
- **最强隔离**：容器或 microVM，代价是启动开销和运维复杂度。

### 选型待定项

- 沙箱对象：agent 生成的任意命令？还是特定构建/测试流程？（决定威胁模型强度）
- 目标内核最低版本（决定 Landlock 可用级别：ABI 1~4 能力差别大）
- 是否需要断网、GUI、多进程树
- 实现语言（Ollupi 主体是 Go；seccomp/Landlock 都有成熟的 Go 绑定，但底层细节用 C/Rust 写再绑定也常见）

## 决策记录

- 2026-12-18：建仓库，记录用途；技术方案待选。
- 2026-12-18 初版实现采用 Go、Landlock ABI 3 和 seccomp，面向一次性 Linux 任务容器。
