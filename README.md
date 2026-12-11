# lumos-api

Lumos（Legil）的登录凭证和 HTTP 调用，供本机所有工作流（video-reskin、video-boomer……）共用。

以前每个工作流各自扫码登录、各自换 access token，同时运行时会互相挤掉。现在：

- **一份登录**：refresh token（DPAPI 加密）存在 `%USERPROFILE%\.lumos-api\credentials.json`，环境变量 `LUMOS_API_HOME` 可覆盖。不放在 `%APPDATA%`：Claude 和 Codex 桌面版都是 MSIX 应用，Windows 会把它们启动的进程写进 AppData 的文件重定向到各自私有的副本（`%LOCALAPPDATA%\Packages\<应用>\LocalCache\Roaming\...`），放在那里等于每个应用一份登录；用户目录本身不受影响。首次使用时自动导入旧存储里最新的登录和其他密钥（`%APPDATA%\lumos-api\`、各应用的重定向副本，以及更早的 `video-reskin`、`video-boomer` 目录）。
- **一个 access token**：换到的 access token 存在 `token.json`，所有进程共用；换 token 在跨进程锁（`token.lock`）里进行。某个进程收到 401 时，先看别的进程是否已经换了新的，有就直接用，不会再换一次把别人挤掉。服务端若在刷新时轮换 refresh token，新值会写回共享存储。
- **同一时间只有一个扫码登录**（`login.lock`）：第二个 `login` 会等第一个结束后直接用它的结果；已存的登录仍有效时不弹二维码。
- **Lumos 每个账号只保留最新的一次登录**：任何地方（另一个工作流、另一台电脑、手机里打开的 Lumos 页面）的新扫码登录都会让之前的 refresh token 失效（刷新时返回 401 `refresh_token record ... not found`）。所以：
  - 网关偶发的 403（`upstream connect error ... connection termination`）只是断连，会重试并报网络错误，不再误报成“登录已失效”，免得工作流为此重新扫码、把别人挤掉。
  - 登录失效时如果另一个进程正在扫码登录，会等那次登录完成后直接用它的结果，不会再发起第二次登录。
  - 登录后会回读共享存储，确认新的登录确实写进去了；写不进去（例如进程被沙箱隔离在这个目录之外）会直接报错，而不是悄悄只在本进程里生效。
- **事件日志** `events.log`（在同一目录）：每次扫码登录、换 token、被拒绝都会记一行（时间、进程号、命令、token 末 8 位），掉线时可以查出是哪个进程、哪次登录造成的。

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

`auth --forget-login` 删除已存的登录。

## 代码里使用

```python
from lumos_api import credentials, lumos, net

media = lumos.upload(path, "image-to-video")
started = lumos.submit_happywan_frames(media, None, prompt, duration=5, aspect_ratio="16:9")
done = lumos.wait(started["generation_id"])
net.download(lumos.result_urls(done)[0], out)
```

- `lumos`：`call`、`user`、`upload`、`generation`、`wait`、`result_urls`；Seedance 2.5（`submit_video_edit`、`submit_image_to_image`）、HappyWan（`submit_happywan_frames` 首尾帧、`submit_happywan_reference` 参考图片、`submit_happywan_video` 参考生视频/视频编辑/视频延长；2–45 秒或 `AUTO_SECONDS` 由模型定时长，480P/720P/1080P）、Magi-2（`submit_video_to_video`、`submit_image_to_video`、`submit_frames_to_video`）、GPT-Image-2.6（`submit_image`）。
- `credentials`：`MissingCredential`、`get_secret` / `save_secret`（其他服务密钥）、`forget_lumos_login`。
- `login.run(timeout, open_image)`：飞书扫码登录，需要 `[login]` 依赖（playwright、pillow）和本机 Edge 或 Chrome。
- `net`：带重试的 urllib 客户端（`json_call`、`request`、`multipart`、`download`、`HttpError`）。

## 测试

```powershell
python -B -m unittest discover -s tests -v
```
