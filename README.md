# lumos-api

Lumos（Legil）的登录凭证和 HTTP 调用，供本机所有工作流（video-reskin、video-boomer……）共用。

## Claude 和 ChatGPT 桌面端同时运行

**同一台机器用同一个 Windows 用户、同一份登录。** 两端可以并行跑生成任务。新扫码可能让同账号原来的 refresh token 失效，刷新时会收到 401 和 `refresh_token record ... not found`。避免各自扫码、复制凭据或给每个项目单独设登录目录。

1. 在两个桌面端各运行 `python -m lumos_api doctor`。它只检查本地环境。核对系统 Python、模块来源和 `shared folder`，默认目录是 `%USERPROFILE%\.lumos-api`。两端都应能打开共享锁、解密已保存的登录。`needs refresh` 只表示短期缓存需要更新。
2. 用 `python -m lumos_api auth` 在线确认账号。若提示无法打开锁、读写文件或解密，先检查沙箱权限和 `LUMOS_API_HOME`。在桌面端获准使用当前 Windows 用户、能读写共享目录的系统 Python 后重试原命令。重新扫码无法修复权限问题。
3. 仅在确实缺少登录或服务端明确拒绝刷新凭据时，在**一端**运行 `python -m lumos_api login --timeout 1800`。另一端会复用这次登录。网关故障或响应异常时稍后重试，不清空凭据。

已经提交的任务若在 `lumos.wait(generation_id)` 期间遇到刷新凭据被撤销，会提示登录，并等待共享登录更新。登录恢复后继续查询同一个任务。若已超时，用原 `generation_id` 再调用 `lumos.wait`，避免重复提交和计费。

## 共享机制和排查

- Windows 下 `credentials.json` 和 `token.json` 分别保存用 DPAPI 加密的 refresh token 和 access token。MSIX 应用可能将 AppData 写入各自的私有副本，因此默认目录位于用户目录下。首次使用默认目录时自动导入旧存储中最新的登录和其他密钥，来源包括 `%APPDATA%\lumos-api`、应用重定向的副本及旧的 `video-reskin`、`video-boomer` 目录。
- 每次请求前在 `token.lock` 内读取共享缓存。过期或收到 401 时，先比较缓存版本。即使刷新后令牌字符串相同，其他进程也能认出这次更新。轮换的 refresh token 会写回共享存储。任务可并行执行，扫码由 `login.lock` 协调。等待扫码的进程会释放令牌锁。
- 同目录的 `events.log` 记录时间、进程号、入口脚本、按环境变量推断的客户端和登录凭据的哈希摘要。可对照 `trade-refused`、`login-qr-start`、`login`、`generation-resumed` 的时间。其他机器或网页上的登录不会出现在本机日志中。旧版日志可能包含服务端回显的凭据及完整命令参数，请勿直接分享。

## 安装

用系统 Python（3.11+），不建虚拟环境：

```powershell
python -m pip install "lumos-api[login] @ git+https://github.com/Finjix/lumos-api.git"
```

本地开发时可以改用可编辑安装：`python -m pip install -e D:\project\lumos-api[login]`。

## 命令

```powershell
python -m lumos_api login --no-open --timeout 1800
```

```powershell
python -m lumos_api auth
```

`auth --forget-login` 会同时清除两个桌面端共用的登录和短期缓存。仅在确实要退出时使用。

## 代码里使用

支持 Magi-2 和 HappyWan 两个视频模型。

Magi-2（`model: magi-2`）只出 1080p，时长 4–30 秒，宽高比 21:9、16:9、4:3、1:1、3:4、9:16，输出 25 fps（`lumos.MAGI_FPS`）。

- `submit_image_to_video` 是参考图片模式，接受 1–10 张参考图片和最多 5 段参考音频，必须带提示词。
- `submit_frames_to_video` 是首尾帧模式，接受首帧和可选的尾帧。
- `submit_video_to_video` 接受 1–5 段参考视频，可带参考图片和音频，输出时长由 `duration` 决定。
- 提示词增强（`enhance_prompt`）默认关闭。

HappyWan（`model: happywan`）输出分辨率可选 `480P`、`720P`、`1080P`，默认 `1080P`。

- 图生视频用 `lumos.upload(path, "image-to-video")` 上传图片。`submit_happywan_frames` 接受首帧、尾帧或首尾两帧，`submit_happywan_reference` 接受 1–50 张参考图片。时长可选 2–45 秒，或传 `lumos.AUTO_SECONDS` 让模型决定。
- 视频编辑用 `lumos.upload(path, "video-to-video")` 上传素材。`submit_happywan_video` 仅支持 `mode="edit"`，默认即为编辑。输出沿用输入视频的时长和宽高比，传入的 `duration` 和 `aspect_ratio` 会被忽略。

```python
from lumos_api import lumos, net

media = lumos.upload(path, "image-to-video")
started = lumos.submit_happywan_frames(media, None, prompt, duration=5, aspect_ratio="16:9")
done = lumos.wait(started["generation_id"])
net.download(lumos.result_urls(done)[0], out)
```

视频编辑示例

```python
video = lumos.upload(video_path, "video-to-video")
started = lumos.submit_happywan_video(prompt, [video], mode="edit")
```

`lumos.wait` 默认立即查询一次任务状态，之后每 60 秒轮询一次，默认持续等待原任务。可用 `poll` 和 `timeout` 设置轮询间隔和单个任务的本地等待时限，单位为秒。可选的 `resubmit` 是无参函数，负责重新提交并返回新任务 ID。仅当服务端明确返回当前任务超时失败时，才会等 3 分钟后调用它，最多 3 次，可能产生新费用。省略该函数时只查询原任务。

- `lumos`：`call`、`user`、`upload`、`generation`、`wait`、`result_urls`。
- `credentials`：`MissingCredential`、`get_secret` / `save_secret`（其他服务密钥）、`forget_lumos_login`。
- `login.run(timeout, open_image)`：飞书扫码登录，需要 `[login]` 依赖（playwright、pillow）和本机 Edge 或 Chrome。
- `net`：带重试的 urllib 客户端（`json_call`、`request`、`multipart`、`download`、`HttpError`）。

## 测试

```powershell
python -B -m unittest discover -s tests -v
```
