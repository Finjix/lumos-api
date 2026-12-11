"""Lumos / Legil web API (the same calls the Legil pages make): login refresh, uploads, Seedance, Magi-2 and
GPT-Image-2.6 generations and results.

Authentication: the Feishu QR login leaves a long-lived `lumos_refresh_token` cookie; it is traded for a short-lived
access token (`LumosBearer`, about 30 minutes). Every process on the machine shares one stored refresh token and one
stored access token: a trade happens under the `token` lock, and a process whose token was refused first picks up a
newer one that another process already traded for, so concurrent tools never push each other out.
"""
from __future__ import annotations

import mimetypes
import re
import threading
import time
from pathlib import Path

from lumos_api import credentials, net
from lumos_api.common import LockTimeout, event, locked

BASE = "https://lumos.diandian.info"
SERVER = BASE + "/legil/server"
DONE = {"Succeeded", "Failed", "PartiallySucceeded", "Cancelled"}
TOKEN_LIFETIME = 20 * 60            # traded again well before the ~30 minute expiry
_TOKEN = {"value": None, "expires": 0.0}
_LOCK = threading.Lock()


class LoginRequired(credentials.MissingCredential):
    pass


class GenerationFailed(RuntimeError):
    def __init__(self, generation: dict):
        message = generation.get("error_message") or generation.get("raw_error_message") or generation.get("status")
        super().__init__(f"generation {generation.get('generation_id')} {generation.get('status')}: {message}")
        self.generation = generation


def _tail(token: str | None) -> str:
    return (token or "")[-8:]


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
                event("trade-gateway-error", status=error.status, body=error.body[:160], token=_tail(token))
                if attempt < 3:
                    time.sleep(delay); delay *= 2
                    continue
                raise RuntimeError(f"Lumos auth gateway unavailable ({error}); retry later, the login itself is fine") from None
            event("trade-refused", status=error.status, body=error.body[:200], token=_tail(token))
            if error.status in (400, 401, 403):
                raise LoginRequired("the Lumos login expired or was revoked (a newer Lumos login of this account, "
                                    "made elsewhere, replaces it): run login again (Feishu QR code)") from None
            raise
    value = net.decode_json(payload)
    access = (value.get("data") or {}).get("lumos_access_token") if isinstance(value, dict) else None
    if not access:
        event("trade-refused", body=str(value)[:200], token=_tail(token))
        raise LoginRequired(f"Lumos refused the stored login ({value}); run login again")
    cookies = "\n".join(v for k, v in headers.items() if k.lower() == "set-cookie")
    rotated = re.search(r"(?:^|[\s,;])lumos_refresh_token=([^;,\s]+)", cookies)
    rotated = rotated.group(1) if rotated and rotated.group(1) != token else None
    event("trade", token=_tail(token), rotated=_tail(rotated) or None)
    return access, rotated


def refresh(token: str | None = None) -> str:
    """Trade a refresh token (the stored one by default) for an access token; a rotated stored token is kept."""
    with locked("token"):
        stored = token is None
        token = token or credentials.lumos_refresh_token()
        access, rotated = _trade(token)
        if rotated and stored:
            credentials.save_lumos_login(rotated)
        return access


def login_in_progress() -> bool:
    """True while another process holds the login lock (a QR code is waiting for its scan)."""
    try:
        with locked("login", timeout=0):
            return False
    except LockTimeout:
        return True


def adopt(token: str, source: str = "qr") -> str:
    """Make a logged-in refresh token the shared login (and check that it really landed there); returns the access
    token. `source` only labels the event log: "qr" for a new login, "stored" for reusing the shared one."""
    with locked("token"):
        access, rotated = _trade(token)
        saved = rotated or token
        credentials.save_lumos_login(saved, {})
        if credentials.lumos_refresh_token() != saved:
            event("adopt-not-stored", token=_tail(saved), path=str(credentials.path()))
            raise RuntimeError(f"the new Lumos login could not be stored in {credentials.path()}; other workflows will "
                               "not see it (is this process sandboxed away from that folder?)")
        _share(access)
        event("login", source=source, token=_tail(saved), path=str(credentials.path()))
        return access


def _share(access: str):
    expires = time.time() + TOKEN_LIFETIME
    credentials.save_access_token(access, expires)
    _TOKEN.update(value=access, expires=expires)


def access_token(force: bool = False, refused: str | None = None, *, wait_for_login: float = 1800) -> str:
    """The shared access token. `force` trades for a new one, unless another process already replaced `refused`.

    When the stored login is refused while another process is in the middle of a QR login, wait (outside the token
    lock, which that login needs) for it and use its result, instead of failing: a failure here makes the calling
    workflow start a second login, and that second login would revoke the first one."""
    with _LOCK:
        if not force and _TOKEN["value"] and time.time() < _TOKEN["expires"]:
            return _TOKEN["value"]
        for round in range(2):
            with locked("token"):
                value, expires = credentials.access_token()
                if value and time.time() < expires and (not force or (refused and value != refused)):
                    _TOKEN.update(value=value, expires=expires)
                    return value
                try:
                    _share(refresh())
                    return _TOKEN["value"]
                except LoginRequired:
                    if round or not login_in_progress():
                        raise
                    stale = credentials.lumos_refresh_token()
            event("wait-for-login", token=_tail(stale))
            with locked("login", timeout=wait_for_login):
                pass
            if credentials.lumos_refresh_token() == stale:
                raise LoginRequired("the Lumos login expired or was revoked, and the login that was in progress "
                                    "did not finish: run login again (Feishu QR code)")
            force = False               # take the access token that login shared
        raise LoginRequired("Lumos keeps refusing the login: run login again")


def _authorized(send):
    """Run `send(access_token)`; on 401 retry once with a newer shared token (or a fresh trade)."""
    used = None
    for attempt in range(2):
        used = access_token(force=attempt > 0, refused=used)
        try:
            return send(used)
        except net.HttpError as error:
            if error.status != 401:
                raise
            event("access-refused", body=error.body[:160], url=error.url.split("?")[0][-60:])
    raise LoginRequired("Lumos keeps refusing the login: run login again")


def call(method: str, path: str, value=None, *, form: tuple[bytes, str] | None = None, timeout: float = 60):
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

    reply = _authorized(send)
    if isinstance(reply, dict) and reply.get("code") not in (0, None):
        raise RuntimeError(f"Lumos {path}: {reply.get('message') or reply.get('msg') or reply}")
    return reply.get("data") if isinstance(reply, dict) else reply


def user() -> dict:
    """The logged-in Lumos user ({"user_id", "name", ...})."""
    reply = _authorized(lambda token: net.json_call("GET", BASE + "/marauders-map/user",
                                                    headers={"Authorization": "LumosBearer " + token}))
    return (reply.get("data") if isinstance(reply, dict) else None) or {}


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


def generation(generation_id: str) -> dict:
    return call("GET", f"/generations/{generation_id}")


def wait(generation_id: str, *, timeout: float = 3600, poll: float = 10, on_poll=None) -> dict:
    """Poll until the generation finishes; raises GenerationFailed unless it succeeded."""
    deadline = time.monotonic() + timeout
    while True:
        value = generation(generation_id)
        if on_poll:
            on_poll(value)
        if value.get("status") in DONE:
            if value["status"] != "Succeeded" or not result_urls(value):
                raise GenerationFailed(value)
            return value
        if time.monotonic() > deadline:
            raise TimeoutError(f"generation {generation_id} still {value.get('status')} after {timeout / 60:.0f} min")
        time.sleep(poll)


def result_urls(value: dict) -> list[str]:
    results = ((value.get("generations") or {}).get("media_result")) or []
    return [row["media_url"] for row in results if row.get("media_url")]
