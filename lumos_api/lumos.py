"""Lumos / Legil web API (the same calls the Legil pages make): login refresh, uploads, Seedance, Magi-2 and
GPT-Image-2.6 generations and results.

Authentication: the Feishu QR login leaves a long-lived `lumos_refresh_token` cookie; it is traded for a short-lived
access token (`LumosBearer`, about 30 minutes). Every process on the machine shares one stored refresh token and one
stored access token: a trade happens under the `token` lock, and a process whose token was refused first picks up a
newer one that another process already traded for, so concurrent tools never push each other out.
"""
from __future__ import annotations

import hashlib
import mimetypes
import re
import time
from pathlib import Path
from typing import Never

from lumos_api import credentials, net
from lumos_api.common import LockTimeout, event, locked, log

BASE = "https://lumos.diandian.info"
SERVER = BASE + "/legil/server"
DONE = {"Succeeded", "Failed", "PartiallySucceeded", "Cancelled"}
TOKEN_LIFETIME = 20 * 60            # traded again well before the ~30 minute expiry
LOGIN_WAIT = 1800


class LoginRequired(credentials.MissingCredential):
    def __init__(self, message: str, *, login_id: str | None = None):
        super().__init__(message)
        self.login_id = login_id


class GenerationFailed(RuntimeError):
    def __init__(self, generation: dict):
        message = generation.get("error_message") or generation.get("raw_error_message") or generation.get("status")
        super().__init__(f"generation {generation.get('generation_id')} {generation.get('status')}: {message}")
        self.generation = generation


def _login_id(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()[:12]


def _refresh_error(token: str, status: int, reply) -> Never:
    # The service includes the entire refresh token in its "record ... not found" error.
    # Never copy the response to logs or exceptions. A proxy error must not start a QR login.
    login_id = _login_id(token)
    if isinstance(reply, dict) and status in (200, 400, 401, 403):
        message = str(reply.get("msg") or reply.get("message") or reply.get("error") or "").lower()
        mentions_token = re.search(r"refresh[_ -]?token", message)
        refusal = re.search(r"not found|invalid|expired|revoked|失效|过期|不存在", message)
        if refusal and (mentions_token or (status == 401 and "code" in reply)):
            event("trade-refused", status=status, login_id=login_id)
            raise LoginRequired("the Lumos login expired or was revoked. Run login on just one desktop "
                                "(Feishu QR code)", login_id=login_id) from None
    event("trade-error", status=status, login_id=login_id)
    raise RuntimeError(f"unexpected Lumos refresh response (HTTP {status}). Retry later without a new QR login") from None


def _trade(token: str) -> tuple[str, str | None]:
    """(access token, rotated refresh token or None) for a refresh token.

    Only an answer from the auth service itself (a JSON refusal) means the login is gone. Lumos keeps just the newest
    login of an account, so a QR login made anywhere else revokes this one. A gateway hiccup (Envoy's plain-text 403
    "upstream connect error") is retried and reported as a network error, never as a lost login: calling it a lost
    login made agents start a fresh QR login, which then revoked the login every other workflow was using."""
    delay = 2.0
    for attempt in range(4):
        try:
            _, payload, headers = net.request("POST", BASE + "/marauders-map/lumos-auth/refresh", attempts=3,
                                              headers={"Cookie": f"lumos_refresh_token={token}", "Accept": "application/json"})
            break
        except net.HttpError as error:
            if error.gateway:
                event("trade-gateway-error", status=error.status, login_id=_login_id(token))
                if attempt < 3:
                    time.sleep(delay); delay *= 2
                    continue
                raise RuntimeError("Lumos auth gateway unavailable. Retry later without a new QR login") from None
            try:
                reply = net.decode_json(error.body.encode())
            except ValueError:
                reply = None
            _refresh_error(token, error.status, reply)
    try:
        value = net.decode_json(payload)
    except ValueError:
        value = None
    data = value.get("data") if isinstance(value, dict) else None
    access = data.get("lumos_access_token") if isinstance(data, dict) else None
    if not isinstance(access, str) or not access:
        _refresh_error(token, 200, value)
    cookies = "\n".join(v for k, v in headers.items() if k.lower() == "set-cookie")
    rotated = re.search(r"(?:^|[\s,;])lumos_refresh_token=([^;,\s]+)", cookies)
    rotated = rotated.group(1) if rotated and rotated.group(1) != token else None
    event("trade", login_id=_login_id(token), rotated_to=_login_id(rotated) if rotated else None)
    return access, rotated


def refresh(token: str | None = None) -> str:
    """Trade a refresh token. A refresh of the shared login always publishes its result to other processes."""
    with locked("token"):
        if token is not None and token != credentials.get_secret(credentials.REFRESH_KEY):
            return _trade(token)[0]
        return _refresh_shared().value


def _refresh_shared() -> credentials.AccessToken:
    """Caller holds the token lock across the trade and publication."""
    access, rotated = _trade(credentials.lumos_refresh_token())
    if rotated:
        credentials.save_lumos_login(rotated)
    return _share(access)


def login_in_progress() -> bool:
    """True while another process holds the login lock (a QR code is waiting for its scan)."""
    try:
        with locked("login", timeout=0):
            return False
    except LockTimeout:
        return True


def adopt(token: str, source: str = "qr") -> str:
    """Make a logged-in refresh token the shared login (and check that it really landed there); returns the access
    token. `source` identifies the new login in the event log."""
    with locked("token"):
        access, rotated = _trade(token)
        saved = rotated or token
        credentials.save_lumos_login(saved, {})
        if credentials.lumos_refresh_token() != saved:
            event("adopt-not-stored", login_id=_login_id(saved), path=str(credentials.path()))
            raise RuntimeError(f"the new Lumos login could not be stored in {credentials.path()}; other workflows will "
                               "not see it (is this process sandboxed away from that folder?)")
        _share(access)
        event("login", source=source, login_id=_login_id(saved), path=str(credentials.path()))
        return access


def _share(access: str) -> credentials.AccessToken:
    return credentials.save_access_token(access, time.time() + TOKEN_LIFETIME)


def access_token(force: bool = False, refused: str | None = None, *, wait_for_login: float = LOGIN_WAIT) -> str:
    """The shared access token. `force` trades for a new one, unless another process already replaced `refused`."""
    return _acquire(wait_for_login, force=force, refused=refused).value


def _acquire(wait_for_login: float, *, force: bool = False, refused: str | None = None,
             revision: str | None = None) -> credentials.AccessToken:
    """Re-read the file on every call. Another desktop may have replaced it during a long generation.
    The token lock already serializes threads and processes. Never hold it while waiting for a QR scan, since
    the login thread needs it to publish the result and look up the user."""
    with locked("token"):
        cached = credentials.cached_access()
        if cached:
            same = cached.value == refused and (revision is None or cached.revision == revision)
            if time.time() < cached.expires and (not force or (refused and not same)):
                return cached
            if same:
                credentials.forget_access_token()
        if not login_in_progress():
            try:
                return _refresh_shared()
            except credentials.MissingCredential:
                # A login may have started while the refresh request was in flight.
                if not login_in_progress():
                    raise
    event("wait-for-login")
    with locked("login", timeout=wait_for_login):
        # Re-entrant login lock: the caller now owns it and can refresh if the other login failed.
        return _acquire(wait_for_login, force=force and refused is not None, refused=refused, revision=revision)


def _authorized(send, *, wait_for_login: float = LOGIN_WAIT):
    """Run `send(access_token)`; on 401 retry once with a newer shared token (or a fresh trade)."""
    used = _acquire(wait_for_login)
    for attempt in range(2):
        try:
            return send(used.value)
        except net.HttpError as error:
            if error.status != 401:
                raise
            event("access-refused", status=error.status)
        if attempt == 0:
            used = _acquire(wait_for_login, force=True, refused=used.value, revision=used.revision)
    # A successful refresh followed by another 401 is not a refusal of the refresh credential.
    raise RuntimeError("Lumos still rejected the access token after refresh. Check service access before retrying, "
                       "without a new QR login")


def call(method: str, path: str, value=None, *, form: tuple[bytes, str] | None = None, timeout: float = 60,
         wait_for_login: float = LOGIN_WAIT):
    """A Legil server call; returns `data` of a `{"code": 0, "data": ...}` reply."""
    url = path if path.startswith("http") else SERVER + path

    def send(token):
        headers = {"Authorization": "LumosBearer " + token}
        if form is not None:
            body, content_type = form
            _, payload, _ = net.request(method, url, body=body, headers={**headers, "Content-Type": content_type,
                                                                          "Accept": "application/json"}, timeout=timeout)
            return net.decode_json(payload)
        # Submitting a generation is not retried: a retry after a lost reply would start (and bill) it twice.
        attempts = 1 if method == "POST" and path.startswith("/generations/") else 4
        return net.json_call(method, url, value, headers=headers, timeout=timeout, attempts=attempts)

    reply = _authorized(send, wait_for_login=wait_for_login)
    if isinstance(reply, dict) and reply.get("code") not in (0, None):
        raise RuntimeError(f"Lumos {path}: {reply.get('message') or reply.get('msg') or reply}")
    return reply.get("data") if isinstance(reply, dict) else reply


def user() -> dict:
    """The logged-in Lumos user ({"user_id", "name", ...})."""
    reply = _authorized(lambda token: net.json_call("GET", BASE + "/marauders-map/user",
                                                    headers={"Authorization": "LumosBearer " + token}))
    data = reply.get("data") if isinstance(reply, dict) else None
    if not isinstance(data, dict) or not data.get("user_id"):
        raise RuntimeError("Lumos returned an unexpected user response. Retry without a new QR login")
    return data


def upload(path: Path, generation_type: str) -> dict:
    """Upload a local file the way the pages do: signed OSS PUT, then the upload callback."""
    path = Path(path)
    content_type = mimetypes.guess_type(path.name)[0] or "application/octet-stream"
    ticket = call("POST", "/input-media-url", {"file_name": path.name, "generation_type": generation_type})
    data = path.read_bytes()
    net.request("PUT", ticket["media_url"], body=data,
                headers={"Content-Type": ticket.get("content_type") or content_type}, timeout=600, attempts=3)
    call("POST", "/upload-callback", form=net.multipart([("file_id", ticket["media_id"])]))
    signed = call("POST", "/output-media-url", {"media_id": ticket["media_id"]})
    return {"media_path": ticket["media_path"], "media_id": ticket["media_id"], "media_url": signed["media_url"],
            "reference_type": "BASE"}


# Seedance 2.5 video edit, and image to image with every option given explicitly.
VIDEO_MODEL = "doubao-seedance-2-5-260628"   # Seedance 2.5
VIDEO_MIN_SECONDS = 4
VIDEO_RESOLUTION = "1080p"          # Seedance 2.5 renders 480p, 720p or 1080p


def submit_video_edit(video: dict, images: list[dict], prompt: str, *, resolution: str = VIDEO_RESOLUTION,
                      model: str = VIDEO_MODEL) -> dict:
    """Seedance 2.5 video edit (the fields the Legil page sends): one reference video of 4-30 s (at most 200 MB),
    up to 30 reference images; the result is as long as the input (no duration), 480p/720p/1080p."""
    body = {"reference_videos": [video], "reference_images": images, "generation_mode": "video_edit",
            "prompt": prompt, "generate_audio": False, "resolution": resolution, "aspect_ratio": "adaptive",
            "output_format": "mp4", "sample_count": 1, "model": model, "frame_count": -1}
    return call("POST", "/generations/video-to-video", body, timeout=120)


def submit_image_to_image(images: list[dict], prompt: str, *, model: str, aspect_ratio: str, resolution: str,
                          quality: str) -> dict:
    body = {"reference_images": images, "prompt": prompt, "aspect_ratio": aspect_ratio, "resolution": resolution,
            "quality": quality, "output_format": "png", "background": "opaque", "output_compression": 100,
            "sample_count": 1, "model": model}
    return call("POST", "/generations/image-to-image", body, timeout=120)


MAGI_MODEL = "magi-2"
MAGI_ASPECTS = ("21:9", "16:9", "4:3", "1:1", "3:4", "9:16")
MAGI_SECONDS = (4, 30)           # slider range on the page, 1 s steps
MAGI_LIMITS = {"videos": 5, "images": 10, "video_mb": 190, "video_seconds": (2, 30), "audios": 5, "image_mb": 28, "audio_mb": 14, "audio_seconds": (2, 30), "prompt": 15000}


def _magi_options(prompt: str, *, duration: int, aspect_ratio: str, generate_audio: bool, enhance_prompt: bool) -> dict:
    if not MAGI_SECONDS[0] <= int(duration) <= MAGI_SECONDS[1]:
        raise ValueError(f"Magi-2 duration must be {MAGI_SECONDS[0]}-{MAGI_SECONDS[1]} s, got {duration}")
    if aspect_ratio not in MAGI_ASPECTS:
        raise ValueError(f"Magi-2 aspect ratio must be one of {MAGI_ASPECTS}, got {aspect_ratio}")
    if len(prompt) > MAGI_LIMITS["prompt"]:
        raise ValueError(f"Magi-2 prompt is limited to {MAGI_LIMITS['prompt']} characters")
    return {"prompt": prompt, "generate_audio": generate_audio, "enhance_prompt": enhance_prompt,
            "resolution": "1080p", "aspect_ratio": aspect_ratio, "duration": int(duration), "sample_count": 1,
            "model": MAGI_MODEL}


def submit_video_to_video(prompt: str, videos: list[dict], *, images: list[dict] = (), audios: list[dict] = (),
                          duration: int = 5, aspect_ratio: str = "16:9", generate_audio: bool = True,
                          enhance_prompt: bool = False) -> dict:
    """Magi-2 video to video (the 视频生视频 page): 1-5 reference videos (mp4/mov, at most 190 MB, 2-30 s in total),
    optional reference images and audios, prompt required; the output length is `duration`."""
    if not 1 <= len(videos) <= MAGI_LIMITS["videos"]:
        raise ValueError("Magi-2 video to video takes 1-5 reference videos")
    if not prompt:
        raise ValueError("Magi-2 video to video needs a prompt")
    body = {"reference_videos": [{**v, "reference_type": "BASE"} for v in videos]}
    if images:
        body["reference_images"] = [{**i, "reference_type": "BASE"} for i in images][:MAGI_LIMITS["images"]]
    if audios:
        body["reference_audios"] = list(audios)[:MAGI_LIMITS["audios"]]
    body.update(_magi_options(prompt, duration=duration, aspect_ratio=aspect_ratio, generate_audio=generate_audio,
                              enhance_prompt=enhance_prompt))
    return call("POST", "/generations/video-to-video", body, timeout=120)


def submit_image_to_video(prompt: str, images: list[dict], *, audios: list[dict] = (), duration: int = 5,
                          aspect_ratio: str = "16:9", generate_audio: bool = True, enhance_prompt: bool = False) -> dict:
    """Magi-2 image to video, 参考图片 mode: 1-10 reference images (+ up to 5 reference audios), prompt required."""
    if not 1 <= len(images) <= MAGI_LIMITS["images"]:
        raise ValueError("Magi-2 reference mode takes 1-10 images")
    if not prompt:
        raise ValueError("Magi-2 reference mode needs a prompt")
    body = {"generation_mode": "image", "reference_images": [{**i, "reference_type": "BASE"} for i in images]}
    if audios:
        body["reference_audios"] = list(audios)[:MAGI_LIMITS["audios"]]
    body.update(_magi_options(prompt, duration=duration, aspect_ratio=aspect_ratio, generate_audio=generate_audio,
                              enhance_prompt=enhance_prompt))
    return call("POST", "/generations/image-to-video", body, timeout=120)


def submit_frames_to_video(first: dict, last: dict | None = None, prompt: str = "", *, duration: int = 5,
                           aspect_ratio: str = "16:9", generate_audio: bool = True, enhance_prompt: bool = False) -> dict:
    """Magi-2 image to video, 首尾帧 mode: a first frame (BASE) and an optional last frame (LAST_FRAME); prompt optional."""
    images = [{**first, "reference_type": "BASE"}] + ([{**last, "reference_type": "LAST_FRAME"}] if last else [])
    body = {"generation_mode": "frames", "reference_images": images}
    body.update(_magi_options(prompt, duration=duration, aspect_ratio=aspect_ratio, generate_audio=generate_audio,
                              enhance_prompt=enhance_prompt))
    return call("POST", "/generations/image-to-video", body, timeout=120)


HAPPYWAN_MODEL = "happywan"
HAPPYWAN_ASPECTS = ("adaptive", "21:9", "16:9", "4:3", "1:1", "3:4", "9:16")    # page default: adaptive
HAPPYWAN_SECONDS = (2, 45)       # slider range, 1 s steps; AUTO_SECONDS lets the model decide (the page default)
HAPPYWAN_RESOLUTIONS = ("480P", "720P", "1080P")
HAPPYWAN_LIMITS = {"images": 50, "image_mb": 30, "image_edge": (240, 8000), "audios": 10, "audio_mb": 15,
                   "audio_seconds": (2, 45), "videos": 10, "video_mb": 200, "video_seconds": (2, 45),
                   "media_total_seconds": 45, "prompt": 25000}
AUTO_SECONDS = -1


def _happywan_options(prompt: str, *, duration: int, aspect_ratio: str, resolution: str, generate_audio: bool,
                      sample_count: int, output_format: str) -> dict:
    if int(duration) != AUTO_SECONDS and not HAPPYWAN_SECONDS[0] <= int(duration) <= HAPPYWAN_SECONDS[1]:
        raise ValueError(f"HappyWan duration must be {HAPPYWAN_SECONDS[0]}-{HAPPYWAN_SECONDS[1]} s or "
                         f"{AUTO_SECONDS} (auto), got {duration}")
    if aspect_ratio not in HAPPYWAN_ASPECTS:
        raise ValueError(f"HappyWan aspect ratio must be one of {HAPPYWAN_ASPECTS}, got {aspect_ratio}")
    if resolution not in HAPPYWAN_RESOLUTIONS:
        raise ValueError(f"HappyWan resolution must be one of {HAPPYWAN_RESOLUTIONS}, got {resolution}")
    if len(prompt or "") > HAPPYWAN_LIMITS["prompt"]:
        raise ValueError(f"HappyWan prompt is limited to {HAPPYWAN_LIMITS['prompt']} characters")
    if sample_count not in (1, 2) or output_format not in ("mp4", "mov"):
        raise ValueError("HappyWan takes 1 or 2 samples and mp4 or mov")
    return {"prompt": prompt or "", "generate_audio": generate_audio, "output_format": output_format,
            "resolution": resolution, "aspect_ratio": aspect_ratio, "duration": int(duration),
            "sample_count": sample_count, "model": HAPPYWAN_MODEL}


def submit_happywan_reference(prompt: str, images: list[dict], *, audios: list[dict] = (), duration: int = 5,
                              aspect_ratio: str = "adaptive", resolution: str = "1080P", generate_audio: bool = True,
                              sample_count: int = 1, output_format: str = "mp4") -> dict:
    """HappyWan image to video, 参考图片 mode: 1-50 reference images (+ up to 10 reference audios, 2-45 s, 45 s in
    total); the prompt names them as 图1/音频1. Duration 2-45 s, or AUTO_SECONDS to let the model choose."""
    if not 1 <= len(images) <= HAPPYWAN_LIMITS["images"]:
        raise ValueError("HappyWan reference mode takes 1-50 images")
    body = {"generation_mode": "reference", "reference_images": [{**i, "reference_type": "BASE"} for i in images]}
    if audios:
        body["reference_audios"] = list(audios)[:HAPPYWAN_LIMITS["audios"]]
    body.update(_happywan_options(prompt, duration=duration, aspect_ratio=aspect_ratio, resolution=resolution,
                                  generate_audio=generate_audio, sample_count=sample_count, output_format=output_format))
    return call("POST", "/generations/image-to-video", body, timeout=120)


def submit_happywan_frames(first: dict | None, last: dict | None = None, prompt: str = "", *, duration: int = 5,
                           aspect_ratio: str = "adaptive", resolution: str = "1080P", generate_audio: bool = True,
                           sample_count: int = 1, output_format: str = "mp4") -> dict:
    """HappyWan image to video, 首尾帧 mode (generation_mode "auto"): a first frame (BASE), a last frame
    (LAST_FRAME), or both; prompt optional, no reference audio."""
    images = ([{**first, "reference_type": "BASE"}] if first else []) \
        + ([{**last, "reference_type": "LAST_FRAME"}] if last else [])
    if not images:
        raise ValueError("HappyWan frames mode needs a first or a last frame")
    body = {"generation_mode": "auto", "reference_images": images}
    body.update(_happywan_options(prompt, duration=duration, aspect_ratio=aspect_ratio, resolution=resolution,
                                  generate_audio=generate_audio, sample_count=sample_count, output_format=output_format))
    return call("POST", "/generations/image-to-video", body, timeout=120)


def submit_happywan_video(prompt: str, videos: list[dict], *, mode: str = "reference", images: list[dict] = (),
                          audios: list[dict] = (), duration: int = 5, aspect_ratio: str = "adaptive",
                          resolution: str = "1080P", generate_audio: bool = True, sample_count: int = 1,
                          output_format: str = "mp4") -> dict:
    """HappyWan video to video: mode "reference" (参考生视频), "edit" (视频编辑: as long as the input, adaptive aspect)
    or "extend" (视频延长: adaptive aspect). 1-10 reference videos (mp4/mov, 24-60 fps, at most 200 MB, 2-45 s,
    45 s in total), up to 50 reference images and 10 reference audios."""
    if mode not in ("reference", "edit", "extend"):
        raise ValueError("HappyWan video mode is reference, edit or extend")
    if not 1 <= len(videos) <= HAPPYWAN_LIMITS["videos"]:
        raise ValueError("HappyWan video to video takes 1-10 reference videos")
    body = {"generation_mode": mode, "reference_videos": [{**v, "reference_type": "BASE"} for v in videos]}
    if images:
        body["reference_images"] = [{**i, "reference_type": "BASE"} for i in images][:HAPPYWAN_LIMITS["images"]]
    if audios:
        body["reference_audios"] = list(audios)[:HAPPYWAN_LIMITS["audios"]]
    if mode != "reference":
        aspect_ratio = "adaptive"
    if mode == "edit":
        duration = AUTO_SECONDS
    body.update(_happywan_options(prompt, duration=duration, aspect_ratio=aspect_ratio, resolution=resolution,
                                  generate_audio=generate_audio, sample_count=sample_count, output_format=output_format))
    return call("POST", "/generations/video-to-video", body, timeout=120)


IMAGE_MODELS = ("gpt-image-2.6-flare", "gpt-image-2.6-sunburst")   # GPT-Image-2.6 Flare (page default) / Sunburst
IMAGE_ASPECTS = ("1:1", "2:3", "3:4", "4:5", "9:16", "16:9", "5:4", "4:3", "3:2", "adaptive")
IMAGE_RESOLUTIONS = ("1K", "2K", "4K")      # 4K is marked experimental; not sent with aspect "adaptive"
IMAGE_QUALITIES = ("low", "medium", "high", "xhigh", "max", "auto")
IMAGE_FORMATS = ("png", "jpeg", "webp")


def submit_image(prompt: str, images: list[dict] = (), *, model: str = IMAGE_MODELS[0], aspect_ratio: str = "1:1",
                 resolution: str = "1K", quality: str = "auto", output_format: str = "png", background: str = "auto",
                 compression: int = 100, sample_count: int = 1) -> dict:
    """GPT-Image-2.6: text to image without `images`, image to image with 1-16 reference images (at most 50 MB each).
    background: transparent/opaque/auto (no transparent for jpeg); compression only for jpeg/webp; 1-10 samples."""
    if model not in IMAGE_MODELS or aspect_ratio not in IMAGE_ASPECTS or resolution not in IMAGE_RESOLUTIONS \
            or quality not in IMAGE_QUALITIES or output_format not in IMAGE_FORMATS:
        raise ValueError("unsupported GPT-Image-2.6 option")
    if background not in ("auto", "opaque") + (() if output_format == "jpeg" else ("transparent",)):
        raise ValueError(f"background {background} is not available for {output_format}")
    if not 1 <= sample_count <= 10 or len(images) > 16 or not prompt or len(prompt) > 32000:
        raise ValueError("GPT-Image-2.6 takes a prompt (<=32000 chars), up to 16 images and 1-10 samples")
    body = {"prompt": prompt, "output_format": output_format, "aspect_ratio": aspect_ratio}
    if aspect_ratio != "adaptive":
        body["resolution"] = resolution
    body.update(quality=quality, background=background, sample_count=sample_count, model=model)
    if output_format != "png":
        body["output_compression"] = compression
    if images:
        body = {"reference_images": [{**i, "reference_type": "BASE"} for i in images], **body}
        return call("POST", "/generations/image-to-image", body, timeout=120)
    return call("POST", "/generations/text-to-image", body, timeout=120)


def generation(generation_id: str, *, wait_for_login: float = LOGIN_WAIT) -> dict:
    return call("GET", f"/generations/{generation_id}", wait_for_login=wait_for_login)


def _wait_for_replacement(generation_id: str, rejected: str, deadline: float):
    """A scan may start *after* the worker saw the refusal. Watch locally without retrying a revoked login."""
    event("generation-paused", login_id=rejected)
    log(f"Lumos login expired while waiting for generation {generation_id}. Run 'python -m lumos_api login' "
        "on one desktop. This worker will resume polling the same generation when the shared login changes.")
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError(f"generation {generation_id} is still waiting for a new Lumos login. "
                               "After login, resume by generation ID without submitting again")
        if _login_id(credentials.lumos_refresh_token()) != rejected:
            event("generation-resumed")
            return
        time.sleep(min(2, remaining))


def wait(generation_id: str, *, timeout: float = 3600, poll: float = 60, on_poll=None) -> dict:
    """Poll an existing job. A revoked login can be replaced by either desktop within the polling timeout."""
    deadline = time.monotonic() + timeout
    while True:
        try:
            value = generation(generation_id, wait_for_login=max(0, deadline - time.monotonic()))
        except LockTimeout:
            if time.monotonic() < deadline:
                raise
            raise TimeoutError(f"generation {generation_id} timed out waiting for shared Lumos access. "
                               "Resume by generation ID without submitting again") from None
        except LoginRequired as error:
            if not error.login_id:
                raise
            _wait_for_replacement(generation_id, error.login_id, deadline)
            continue
        if on_poll:
            on_poll(value)
        if value.get("status") in DONE:
            if value["status"] != "Succeeded" or not result_urls(value):
                raise GenerationFailed(value)
            return value
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError(f"generation {generation_id} still {value.get('status')} after {timeout / 60:.0f} min")
        time.sleep(min(poll, remaining))


def result_urls(value: dict) -> list[str]:
    results = ((value.get("generations") or {}).get("media_result")) or []
    return [row["media_url"] for row in results if row.get("media_url")]
