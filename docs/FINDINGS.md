# V360 Pro / CloudBirds PPCS findings

This document records the reverse-engineering findings that led to the
`v360-rtsp-native` implementation. It contains no device password, DID, or other
credential from a tested camera.

## Target

- Android package: `com.dayunlinks.cloudbirds` (V360 Pro)
- APK inspected: version `7.3.0`, versionCode `718`, minSdk 24, targetSdk 36
- Split APKs included `base.apk`, `split_config.arm64_v8a.apk`,
  `split_config.en.apk`, `split_config.xxhdpi.apk`
- Native PPCS library in the arm64 split:
  `lib/arm64-v8a/libPPCS_API.so`
  - SHA-256:
    `1bcdf00f6f7dac8e493907374be3abffdf2dbd7274d0d8dffcbaad009ef6a8e6`
  - `PPCS_GetAPIInformation`: version `5.2.2.0`, built Jul 3 2025
  - Exported both C and JNI entry points for `PPCS_Initialize`,
    `PPCS_ConnectByServer`, `PPCS_Write`, `PPCS_Read`, `PPCS_Check`, etc.

## Android app data

On a rooted device, the app's Room database is at:

```text
/data/user/0/com.dayunlinks.cloudbirds/databases/com.dayunlinks.cloudbirds.db
```

The `device_info` table contains one row per bound camera. Relevant columns
observed in the schema and a test row (values omitted):

- `did` - device ID
- `pwd` - camera device password, stored in plaintext
- `dev_name` - display name
- `dev_type` - device type string; a normal camera was type `01`
- `is_shared_device`, `shared_device_id`, `shared_auth`, `userNo` in `extra`

The app preference file `shared_prefs/qn.xml` stores values keyed by suffixes
containing the DID, for example `device_ip_<DID>`, `device_flash_version_<DID>`,
and `device_manufacture_<DID>`. The string values are AES-128-ECB encrypted and
base64 encoded. They decrypt using the static app key found in
`SharedPreferencesUtil` (`24QLQzq5DZjy4oiu`). Decrypted fields included the
camera's cached LAN IP, service IP, firmware string, and device capabilities.

Other app constants found during APK inspection:

- `AesUtil.DATA_KEY = "iyy17m8d2ah9care"` (also used by the QR share-code
  decoder)
- `AesUtil.WEB_KEY = "iyy18m8d25h9care"`
- `AesUtil.DOMAIN_KEY = "GO9gbwFjTcP9QOXR"`
- `AesUtil.URL_KEY = "24QLQzq5DZjy4boX"`
- `SharedPreferencesUtil.password = "24QLQzq5DZjy4oiu"`

The camera password is not the V360 Pro account password. The QR share-code path
is base64 of AES-128-ECB ciphertext with PKCS7 padding, using
`iyy17m8d2ah9care`; the JSON payload contains `did`, `pwd`, `name`, etc.

## PPCS LAN-direct protocol

The native server uses only the LAN UDP protocol on camera port `32108`; it does
not need the Android library, DID, cloud init strings, or PPCS server keys.

### Handshake

1. Client sends LAN search `F1 30 00 00` to UDP `32108` (direct camera address,
   subnet broadcast, and limited broadcast are attempted).
2. Camera replies from a random UDP source port with `F1 41` PunchPkt.
   Observed PunchPkt payload is 20 bytes and carries the device identity.
3. Client echoes the exact PunchPkt back to the camera's source port.
4. Camera sends `F1 43` (extended DevLgn, 44-byte payload).
5. Client replies with `F1 44` SDevLgnAck, 20 bytes total: 4-byte header
   (`F1 44 00 10`), 8 zero bytes, local port twice as big-endian u16, local IPv4
   as big-endian u32.
6. Camera sends `F1 42` P2P_RDY.

### DRW transport

- Data packet outer header: `F1 D0` + total payload length big-endian u16.
- Inner header: `D1 channel seq_be16` followed by payload; payload is split into
  1024-byte chunks, each with its own sequence number per channel.
- Receiver sends `F1 D1` ACK frames:
  `F1 D1 [len u16] [D1 channel count u16] [seq_be16 ...]`.
- Sequence numbers are reordered per channel; missing packets are waited for
  rather than skipped.
- Keepalive: `F1 E0` and reply `F1 E1`; the camera also sends `F1 42`/`F1 E0`
  keepalives. The receiver sends `F1 E1` replies.
- On session close, `F1 F0` is sent.

### Channels and IOCTRL

- Channel 0: IOCTRL command and response channel.
- Channel 2: live audio/video stream (concatenated 32-byte AV headers and data).
- Channel 3: observed separate audio-related channel; not used by the native
  server.

IOCTRL frame on channel 0:

- 24-byte little-endian header:
  - magic `88 88 76 76` (`0x76768888`)
  - payload length u32
  - command ID u32
  - 12 bytes reserved/zero
- Commands used by the native server:
  - `0x10` login: 72-byte payload; password bytes `0..63` (zero padded), share
    flag at byte `64`, user ID u32 at bytes `68..71`.
  - `0x01` live start: 20-byte payload; resolution u32, stream type u32 (`2` =
    audio+video), sub-channel u32 (`0`), 8 bytes zero.
  - `0x03` live stop: 4 zero bytes.
  - `0x1001` PTZ command: 8 bytes `[direction, 8, 0, 0, 0, speed, channel, 0]`.
    Upstream `ppcs` sets byte 6 to `speed`; preserved for parity.
  - `0x1008` set PTZ position: u32 channel, i16 x, i16 y.
  - `0x100E` go to origin/home: u32 value.
  - `0x0370` set video mode: u32 channel, byte mode (`0` normal, `3` 180-degree
    flip), reserved.
- Responses observed:
  - login: command `0x10` with 12-byte payload, first byte `0` = success.
  - live start: command `0x02` with 24-byte payload:
    `codec u32, width u32, height u32, audio_codec u32, result u32, extra u32`.
    Tested camera returned codec `3` (H.264), `1280x720`, audio `82` (G.711A),
    result `0`.

## AV frames on channel 2

32-byte little-endian header:

| Offset | Size | Field |
|---:|---:|---|
| 0 | 4 | flag |
| 4 | 4 | payload length |
| 8 | 4 | PTS (milliseconds) |
| 12 | 4 | frame type |
| 16 | 4 | frame count |
| 20 | 4 | online count |
| 24 | 4 | codec ID |
| 28 | 4 | reserved/sub |

Observed flags and codecs:

- `0x19860FF1` - normal video frame
- `0x19860518` - first/start video frame
- `0x19860FF2` - audio frame
- `0x19860520` - target frame flag (seen in the Android app, not required by the
  native server)
- codec `3` - H.264 Annex-B; codec `5` - H.265; codec `82` - G.711A

Observed camera behavior: H.264 Main 1280x720 at 15 fps, IDRs about every 3
seconds; G.711A 8 kHz audio in 320-byte frames.

## RTP / RTSP mapping in `v360-rtsp-native`

- Video: RTP payload type 96, 90 kHz timestamp (`pts_ms * 90`), marker on the
  final packet of an access unit. NALs <= 1400 bytes are sent as single-NAL
  packets; larger NALs use FU-A (type 28).
- Audio: RTP payload type 8 (PCMA), 8 kHz timestamp (`pts_ms * 8`), chunks up to
  1400 bytes.
- SDP advertises `H264/90000` with `sprop-parameter-sets` from the latest
  SPS/PPS, and `PCMA/8000` when audio is enabled.
- Every IDR is made self-contained: cached SPS/PPS are prepended if the camera
  frame omitted them.
- New RTSP clients wait for the next keyframe (up to ~3 seconds).
- RTSP supports TCP interleaved and UDP; interleaved channels are allocated per
  client so audio cannot collide with video when a client requests `0-1` for both.
- HTTP status counters count H.264 video frames from the first keyframe onward.

## LED / IR / white-light feature map (V360 Pro 7.3.0)

Reverse-engineered from the installed APK (`com.dayunlinks.cloudbirds`, version
7.3.0, versionCode 718). Commands live in `ppcs.sdk.cmd.CMD`; Android wrappers are
in `ppcs.sdk.P2pSDK`, `SettingViewMode`, and `LiveViewModel`. Payload offsets
below are relative to the command payload (the APK constructors read the same
fields at offset +4 because their `byte[]` includes the 4-byte command ID).

### App capability and UI gating

- `DeviceSettingFragment.initNormalSettingView` wires `mivLedLight` to
  `DeviceLedSettingFragment` and `mivLight` to `DeviceLightModeFragment`.
- The LED row stays hidden until `IOCTRL_GET_LED_STATE` answers:
  `initLedView()` sends the GET and `initLedView$lambda$38` sets the row visible
  only after a response arrives.
- `DeviceLightModeFragment` always queries `GET_DOUBLE_LIGHT_MODE` and
  `GET_WHITE_LIGHT_EN`. Modes `>= 20` switch to the small-device/new-light layout
  (`20`, `21`, `22`); modes `1..5` use the classic layout. Bit 7 of `enDimLight`
  advertises dim-light support and enables the extra dim switch (`0x81`/`0x80`).
- The timed white-light section is shown only when `GET_WHITE_LIGHT_EN` returns
  `result == 0`; the timed switch only enables when the returned schedule has 7
  days of 24 hour masks.
- The street-lamp row is shown only for `DeviceUtil.isStreetLamp(devType)`.
- Pet LED is queried and exposed only on low-power devices
  (`DeviceUtil.isLowPowerDevice`), including pet-feeder/telecontrol-car live
  screens. White-light mode `21` is blocked when low-power `workMode != 1`
  ("continuous fill light unsupported").
- Warning LED has SDK wrappers (`P2pSDK.getWarnLed`,
  `SettingViewMode.getWarnLed`) but no call sites in the 7.3.0 UI.

### Camera LED state

- `IOCTRL_GET_LED_STATE`: request `1289` (`0x0509`), response `1290` (`0x050a`).
  Request payload: 1 zero byte. Response payload byte `0`: `status` (`0` off,
  `1` on).
- `IOCTRL_SET_LED_STATE`: request `1291` (`0x050b`), response `1292` (`0x050c`).
  Request payload: 1 byte `0`/`1`. Response payload byte `0`: `status`.
- `DeviceLedSettingFragment` calls `setLedStatus(1/0)` from the switch, then
  re-queries `getLedStatus()`.
- Test camera: GET and SET timed out waiting for `0x050a` / `0x050c`; not
  supported by this firmware.

### Warning LED (read-only in 7.3.0)

- `IOTYPE_USER_IPCAM_GET_WARN_LED`: request `33030` (`0x8106`), response `33031`
  (`0x8107`). Request payload: 4 zero bytes. Response payload:
  - `openSwitch` u32 at `0..4`
  - `secs` u32 at `4..8`
- No setter exists in `P2pSDK`, and the `SettingViewMode` wrapper has no callers.
- Test camera: timed out waiting for `0x8107`.

### Double-light mode (IR / color / AI / off)

- `IOTYPE_USER_IPCAM_GET_DOUBLE_LIGHT_MODE`: request `33124` (`0x8164`),
  response `33125` (`0x8165`); request payload 4 zero bytes. Response payload:
  - `mode` u32 at `0..4`
  - `enDimLight` u8 at `4`: bit 7 = dim-light supported (APK checks sign bit via
    `Math.abs(b >> 7) == 1`), bit 0 = dim-light open
  - `brightness` u8 at `5`
  - two reserved bytes at `6..8`
- `IOTYPE_USER_IPCAM_SET_DOUBLE_LIGHT_MODE`: request `33126` (`0x8166`),
  response `33127` (`0x8167`); request payload 8 bytes:
  - `mode` i32/u32 at `0..4`
  - `enDimLight` u8 at `4`
  - `brightness` u8 at `5`
  - two zero bytes at `6..8`
  - response payload: `result` u32 at `0..4` (`0` = success)
- Modes recovered from `DeviceLightModeFragment` and `LightSettingDialog`:
  - `1` = black-and-white / IR (`cbBlackWhiteLight`, `rb_white_color_light`)
  - `2` = all-color / white light (`cbAllColorLight`, `rb_all_color_light`)
  - `3` = AI / smart auto (`cbAiLight`, `rb_ai_light`)
  - `4` = black-and-white/auto with dim-light option (`cbBlackWhiteLight1`,
    `rb_auto_light`)
  - `5` = close/off (`cbClose`, `rb_close_light`)
  - `20` = smart light, new layout (`DOUBLE_LIGHT_MODE_SMART`)
  - `21` = white light, new layout (`DOUBLE_LIGHT_MODE_WHITE`)
  - `22` = off, new layout (`DOUBLE_LIGHT_MODE_CLOSE`)
- Classic layout mode clicks call `setLightMode(mode, 0, 0)` by default. With
  dim-light support, modes `1/2/3/4/5` send `0x80` when the dim switch is off and
  `0x81` when it is on (mode 1 disables the switch and sends `0x80`).
- New layout mode `20/21/22` uses `setDoubleLightSelection(mode)` which sends
  `mode, enDimLight=0, brightness=sbWhiteBright.progress`; the slider is 1-100.
  If returned brightness is `0`, the brightness controls are hidden.
- The live `LightSettingDialog` sends `enDimLight = isOpenDmLight ? 1 : 0` (not
  `0x80/0x81`) and sends brightness only for modes `>= 20`. Its result callback
  is `setLightMode(mode, open ? 1 : 0, mode < 20 ? 0 : brightness)`.
- On the classic test camera, `mode=2` with brightness 0 or 100 both produced
  color/white-light output while GET reported brightness `0`; brightness is
  effectively stored for modes `20/21/22` on the newer layout.
- Test camera results:
  - initial GET: `mode=3` (AI smart), `en_dim_light=0`, `brightness=0`,
    `support_dim_light=false`
  - `POST /api/light {"mode":"ir"}` -> `result=0`; next GET `mode=1`; RTSP
    snapshot was monochrome IR
  - `POST /api/light {"mode":"color","brightness":1}` -> `result=0`; next GET
    `mode=2`; snapshot switched to color/white-light output
  - `POST /api/light {"mode":"off"}` -> `result=0`; next GET after ~0.9 s
    reported `mode=3` again (camera reverted in the dark test environment)
  - restoring `mode=3` -> `result=0`; snapshot returned to the original AI/IR view
  - raw modes `20/21` were accepted with `result=0` in ONVIF tests but the
    classic camera reverted to `mode=3` on the next GET (new-layout modes are
    firmware/device dependent).

### Timed white-light schedule

- `IOTYPE_USER_GET_WHITE_LIGHT_EN`: request `33256` (`0x81e8`), response `33257`
  (`0x81e9`); request payload 4 zero bytes. Response payload:
  - 84 bytes weekday schedule at `0..84`
  - `enable` u32 at `84..88` (`0` off, `1` on)
  - `result` u32 at `88..92` (`0` success)
- `IOTYPE_USER_SET_WHITE_LIGHT_EN`: request `33254` (`0x81e6`), response `33255`
  (`0x81e7`); request payload 88 bytes:
  - 84 bytes weekday schedule at `0..84`
  - `enable` u32 at `84..88`
  - response payload: `result` u32 at `0..4`
- Schedule encoding:
  - 7 days (Sunday through Saturday in the UI; day index `0..6`), 12 packed
    bytes per day (`84` bytes total).
  - Each byte holds two 4-bit masks: low nibble = even hour (`0,2,...,22`), high
    nibble = odd hour (`1,3,...,23`). `createBuffer` packs
    `lowHeightToByte(hour[2*i], hour[2*i+1]) = (low & 15) | ((high & 15) << 4)`.
  - Each hour mask is 4 bits for 15-minute slots: bit 0 = `:00-:15`, bit 1 =
    `:15-:30`, bit 2 = `:30-:45`, bit 3 = `:45-:00`.
  - `DeviceLightModeFragment.buildSelectHour()` default when enabling with no
    prior schedule: every day hours `20..23` and `0..5` fully set
    (`0x0f` per hour), i.e. 20:00-06:00 daily.
- UI flow:
  - Main light screen has `swTimedWhiteLight` and a time row. Turning it on
    with an existing 7x24 schedule sends that schedule with `enable=1`; with no
    schedule it calls `commitProtection()` which builds the default 20:00-06:00
    schedule for all days and sends `enable=1`. Turning it off sends the
    existing/edited schedule with `enable=0`. If the camera's GET response does
    not contain 7 days of 24 entries, the switch reverts.
  - `AddWhiteLightTimeDialog` selects weekdays with buttons and start/end times
    with 15-minute steps. If any selected time falls in hours `8..16` (08:00-
    17:00) it shows the "selected period contains daytime" hint and allows
    "save anyway"; saving rebuilds selected days with the new masks and clears
    unselected days, then sends `enable=1`.
  - `DeviceLightProtectionFragment` / `DeviceLightProtectionDetailFragment` are
    a separate full-week grid editor: each day is a `Protection` list of 24
    hour masks; selecting a day opens `ScheduleDayLineEdit`, and saving copies
    modified days into the existing 7-day list and sends `enable=1`.
  - `dealTimeHint()` displays a single contiguous range from the first day with
    data (including next-day/overnight ranges) and marks whether all days share
    the same window.
- Test camera: GET timed out waiting for `0x81e9`; schedule is not supported by
  this firmware.

### Pet LED (low-power devices)

- `IOTYPE_USER_PET_LED` bundles four command IDs:
  - GET request `33180` (`0x819c`), GET response `33181` (`0x819d`)
  - SET request `33182` (`0x819e`), SET response `33183` (`0x819f`)
- Request payload: `createBuffer(int)` is a 4-byte little-endian int (GET sends
  `0`; SET sends state `0`/`1`). Response payload: `state` u32 at `0..4` for
  both GET and SET response constructors.
- Queried in `LiveViewModel.onConnectStatus` only when
  `DeviceUtil.isLowPowerDevice(devType)`; toggled from low-power live menus
  (`SingleLiveFragment.dealCarViewUi`, `DoubleLiveFragment.initCarPtz` /
  `initHpMenuView`), which send `1`/`0` and redraw the pet icon.
- Test camera: GET timed out waiting for `0x819d`.

### Road lamp / street light (street-lamp device types)

- `IOTYPE_USER_GET_ROAD_LAMP_HIGHLIGHT`: request `33188` (`0x81a4`), response
  `33189` (`0x81a5`); request payload 4 zero bytes. Response payload:
  - `mode` u32 at `0..4` (`0` = not open/off, `1` = on when someone passes,
    `2` = always on)
  - `brightnessPer` u8 at `4` (0-100%)
- `IOTYPE_USER_SET_ROAD_LAMP_HIGHLIGHT`: request `33190` (`0x81a6`), response
  `33191` (`0x81a7`); request payload 5 bytes:
  - `mode` i32/u32 at `0..4`
  - `brightnessPer` u8 at `4`
  - response payload: `result` u32 at `0..4`
- `IOTYPE_USER_GET_ROAD_LAMP_LOWLIGHT`: request `33192` (`0x81a8`), response
  `33193` (`0x81a9`); request payload 4 zero bytes. Response payload:
  - `mode` u32 at `0..4`
  - `brightnessPer` u8 at `4`
- `IOTYPE_USER_SET_ROAD_LAMP_LOWLIGHT`: request `33194` (`0x81aa`), response
  `33195` (`0x81ab`); request payload 5 bytes (`mode` i32 at `0..4`,
  `brightnessPer` u8 at `4`); response payload `result` u32 at `0..4`.
  `SettingViewMode.setStreetLowLight(percent)` always sends `mode=2`.
- `IOTYPE_USER_GET_ROAD_LAMP_TIME`: request `33184` (`0x81a0`), response `33185`
  (`0x81a1`); request payload 4 zero bytes. Response payload is the same layout
  as white-light schedule: 84 bytes at `0..84`, `enabled` u32 at `84..88`,
  `result` u32 at `88..92`.
- `IOTYPE_USER_SET_ROAD_LAMP_TIME`: request `33186` (`0x81a2`), response `33187`
  (`0x81a3`); request payload 88 bytes: 84-byte schedule at `0..84` plus computed
  enable flag at `84..88`; response payload `result` u32 at `0..4`.
  `createBuffer` sets enable to `1` if any nibble equals `15` (whole-hour slots),
  otherwise `0`.
- UI:
  - `DeviceSettingFragment.initStreamLamp` shows `mivStreetLamp` only when
    `DeviceUtil.isStreetLamp(devType)`.
  - `DeviceSettingStreetLightSettingFragment` summarizes the timed schedule,
    high-light mode/percentage, and low-light percentage; it links to
    `DeviceStreetHighLightSettingFragment` (mode 0/1/2 + 0-100% slider),
    `DeviceStreetDefaultLightSettingFragment` (low-light percentage slider ->
    `setStreetLowLight(percent)` -> mode 2), and
    `DeviceStreetLightProtectionFragment` / `DeviceStreetProtectionDetailFragment`
    (7-day hour schedule editor, whole-hour 0/15 masks).
- Test camera results: highlight GET timed out waiting for `0x81a5`, lowlight for
  `0x81a9`, schedule for `0x81a1`; road lamp is not implemented on this unit.

### Test camera support matrix

| Feature | GET request -> response | Result on test camera |
|---|---|---|
| Double-light mode | `0x8164` -> `0x8165` | Works (modes 1/2/3, 5 reverts) |
| LED state | `0x0509` -> `0x050a` | Timeout (unsupported) |
| LED set | `0x050b` -> `0x050c` | Timeout (unsupported) |
| Warning LED | `0x8106` -> `0x8107` | Timeout (unsupported) |
| White-light schedule | `0x81e8` -> `0x81e9` | Timeout (unsupported) |
| Pet LED | `0x819c` -> `0x819d` | Timeout (unsupported) |
| Road-lamp highlight | `0x81a4` -> `0x81a5` | Timeout (unsupported) |
| Road-lamp lowlight | `0x81a8` -> `0x81a9` | Timeout (unsupported) |
| Road-lamp schedule | `0x81a0` -> `0x81a1` | Timeout (unsupported) |

### ONVIF translation in `v360-rtsp-native`

The native server exposes ONVIF Device, Media, PTZ, and Imaging services and
WS-Discovery, translating to PPCS commands:

- Imaging `GetImagingSettings` / `SetImagingSettings` / `GetOptions`:
  - `IrCutFilter=OFF` <-> mode `1` (IR / black-and-white)
  - `IrCutFilter=ON` <-> mode `2` (all-color / white light)
  - `IrCutFilter=AUTO` <-> mode `3` (AI / smart)
  - `Brightness` 0-100 -> double-light `brightness` byte
  - Vendor extension namespace `http://v360.local/onvif/light`
    (`<v360:LightControl>`): exposes raw `Mode`, `ModeName`, `EnDimLight`,
    `SupportDimLight`, `DimLightOpen`, `Brightness`; accepts raw `Mode`
    (`1..5`, `20..22`), `EnDimLight`, and `DimLightOpen` on set. When the camera
    supports the white-light schedule, Get includes
    `<v360:WhiteLightSchedule enabled="true|false">BASE64</v360:WhiteLightSchedule>`
    (standard base64 of the 84 schedule bytes) and Set accepts the same element.
    `GetOptions` reports raw modes, brightness range, and supported flags.
- Auxiliary commands advertised only when the startup non-mutating probe gets a
  response from the matching camera GET:
  - `tt:IRLamp|On` -> mode 1; `tt:IRLamp|Off` -> mode 5; `tt:IRLamp|Auto` -> mode 3
  - `WhiteLight|On` -> mode 2; `WhiteLight|Off` -> mode 5; `WhiteLight|Auto` -> mode 3
  - `WhiteLightSchedule|On/Off` -> enable/disable the existing white-light schedule
  - `tt:LED|On/Off` -> `IOCTRL_SET_LED_STATE`
  - `PetLed|On/Off` -> `IOTYPE_USER_PET_LED` SET
  - `LightMode|<n>` / `V360LightMode|<n>` are also accepted for raw modes
    (not advertised; useful for modes 4/5/20/21/22)
- At startup the server concurrently probes the non-mutating light GET commands
  (light, LED, pet LED, warning LED, white-light schedule, road-lamp highlight/
  lowlight/schedule). Unsupported branches time out in 3 seconds; only supported
  auxiliary commands are advertised in Device `GetServiceCapabilities` and PTZ
  `GetNodes`. On the test camera the probe reported double-light=true and all
  other light features false, so ONVIF advertises only the six IRLamp/WhiteLight
  commands.
- PTZ `ContinuousMove` maps ONVIF pan/tilt signs (`x>0` right, `y>0` up) to PPCS
  directions and speed to 1-8; `Stop`, `GotoHomePosition`, `GetStatus`,
  `RelativeMove` (timed pulse), and `AbsoluteMove` (normalized to signed pan/tilt
  degrees, best effort) are translated to the PPCS PTZ commands. The test unit's
  motor is disconnected, so physical motion is unverified.

## Session health and disconnect root causes (field observations)

On 2026-12-30/31 WIB on host `t210-antix` (`192.168.1.100`), three distinct
events were observed:

### 1. 00:21-01:51 WIB outage on v0.2.0

- `/var/log/v360-rtsp/current` shows normal starts and streams. At `17:21:09 UTC`
  (00:21:09 WIB), the camera stopped sending media. The old loop logged
  `no camera data for 5s; resending live start` every 5 seconds for about 90
  minutes but stayed on the same stale PPCS session.
- LightNVR recording for `v360` stopped at `00:22:04` and resumed at `01:52:03`
  WIB, a 5,399-second gap. The record watchdog restarted LightNVR repeatedly but
  did not restart the decoder.
- At `01:51:37-44 WIB` the host NIC logged `r8169 ... eth0: Link is Down/Up`.
  The decoder's next send failed with `Network is unreachable`; runit restarted
  it at `01:51:52 WIB`, and the fresh PPCS session restored video immediately.
- The WAN was not disconnected yet at this time (WAN disconnect happened around
  01:00-02:00), so this outage was the old decoder's stale-session bug, not WAN.

### 2. v0.2.1 reconnects during the WAN-off period

- v0.2.1 was deployed at `02:11 WIB`; WAN/WISP was disconnected around
  `01:00-02:00` and reconnected around `09:00-10:00`.
- While WAN was still down, v0.2.1 automatically reconnected at `07:14:37`,
  `08:15:11`, `08:45:09`, and `09:15:45 WIB` after camera media stalls, using
  fresh LAN PPCS handshakes with no internet.
- This confirms the decoder itself works without internet and the camera
  accepts fresh PPCS sessions while WAN is down, though camera media can still
  stall occasionally.

### 3. 10:02-10:23 WIB outage: IP swap

- Another eth0 link flap happened at `10:02:47-10:02:54 WIB`; after WAN was
  back, DHCP/IP addresses had swapped between the V360 and v380 cameras.
- ARP/MAC evidence: the V360 MAC `8c:bd:37:8a:9b:89` was on `.102` before the
  flap and was on `.103` afterward; `.102` now has MAC `38:2a:8c:3f:ab:cb`
  (the v380).
- The v360 decoder config still targeted `.102`, so every reconnect attempt
  reached the wrong device and got `No PunchPkt response from camera`, even
  though ping and the phone app (using the camera's current address/cloud
  record) worked.
- After changing `camera_ip` to `192.168.1.103` at `10:23:33 WIB`, the decoder
  connected at `10:23:34 WIB` and streamed normally.

Code fix in `v360-rtsp-native` (v0.2.1): after `--stale-timeout` seconds
(default 20) without camera data, the main loop closes the stale session and
reconnects in-process with backoff (1, 2, 4, 8, 10 seconds), while RTSP, HTTP,
ONVIF, and WS-Discovery listeners stay bound. HTTP/ONVIF share a swappable
`SharedSession` handle, so they return 503/SOAP faults while disconnected and
use the new session as soon as it is established.

The host `record-watchdog` script was also updated to monitor WAN internet
reachability (ping `1.1.1.1` every 60 seconds), log UP/DOWN transitions with
outage duration to `/var/log/record-watchdog.log`, and include `internet=...`
in LightNVR restart messages.

Verified with a synthetic PPCS handshake responder: after a 5-second stale
timeout the decoder retried while the responder was blocked, logged
`PPCS reconnect failed ... retrying in 1s`/`2s`, then reconnected when the
responder returned (`PPCS reconnect succeeded; stream resumed`); HTTP
`/api/light` reached the new session through the shared handle.

## Windows-specific finding

On Windows, a PPCS UDP socket bound to `0.0.0.0:0` did not receive the camera's
PunchPkt reply. Binding the socket to the local IPv4 interface selected by a UDP
route probe to the camera, and also sending the LAN search to the subnet
broadcast address, made the handshake work reliably. This change is in
`ppcs/src/session.rs::connect_direct` and `handshake`.

## Verification highlights

- Live native binary against a V360 Pro / FH8616-family camera:
  - RTSP/TCP and RTSP/UDP: ffmpeg decoded 30 frames in a 2-second run,
    H.264 Main 1280x720 at 15 fps plus PCMA 8000 Hz audio.
  - `GET /api/status`: returned configured DID, `1280x720`, live counters,
    ~15 fps, streaming bitrate.
  - `POST /api/video/mode`: `flip` visibly rotated the image 180 degrees;
    `normal` restored it.
  - PTZ API commands returned `{"ok":true}`; physical motion could not be
    observed because the test camera's pan/tilt motor was disconnected.
  - `GET /api/light` returned the current AI mode; `POST /api/light` switched to
    IR (`mode=1`) and color/white light (`mode=2`) with `result=0`, confirmed by
    the next GET and RTSP snapshots; mode `3` was restored at the end.
  - `GET /api/white-light/schedule` (`0x81e9`), `/api/pet-led` (`0x819d`),
    `/api/road-lamp/highlight` (`0x81a5`), `/api/road-lamp/lowlight` (`0x81a9`),
    `/api/road-lamp/schedule` (`0x81a1`), `/api/led` (`0x050a`), and
    `/api/warn-led` (`0x8107`) all timed out, so these features are not
    supported by this camera firmware.
  - ONVIF Device, Media, PTZ, and Imaging services were exercised with raw SOAP
    requests and with the `onvif-zeep` Python client:
    - `GetDeviceInformation`, `GetCapabilities`, `GetServices`,
      `GetServiceCapabilities`, `GetSystemDateAndTime`, `GetScopes`,
      `GetHostname`, and `GetUsers` parsed successfully.
    - `GetProfiles` returned one H.264/G.711 profile with a live
      `GetStreamUri` (`rtsp://<host>:8554/v360`); `GetVideoSources` and
      `GetVideoEncoderConfigurationOptions` parsed successfully.
    - `GetNodes`, `GetConfigurations`, `GetConfigurationOptions`, `GetStatus`,
      `ContinuousMove`, `Stop`, and `GotoHomePosition` returned valid responses;
      `GetStatus` changed from `IDLE` to `MOVING` after `ContinuousMove`.
    - `GetImagingSettings` returned `IrCutFilter=AUTO`; `SetImagingSettings`
      with `IrCutFilter=OFF`, `ON`, and `AUTO` changed the camera to modes `1`,
      `2`, and `3` (confirmed by the next GET and the HTTP light endpoint), and
      mode `3` was restored.
    - Device and PTZ `SendAuxiliaryCommand` accepted `WhiteLight|On` and
      `tt:IRLamp|Auto` and switched modes `2` and `3`.
    - WS-Discovery Probe received a unicast `ProbeMatches` reply with matching
      `RelatesTo`, `XAddrs=http://<PC-IP>:8000/onvif/device_service`, and scopes.
    - Startup capability probe reported `double-light=true`, `led=false`,
      `white-light-schedule=false`, `pet-led=false`, `road-lamp=false`; ONVIF
      advertised only the six IRLamp/WhiteLight auxiliary commands.
- Synthetic PPCS responder:
  - RTSP/TCP and RTSP/UDP decoded with ffmpeg.
  - `dump` wrote 25 decoded 1280x720 frames (1,623,475 bytes).
  - QR decoder recovered a generated AES-128-ECB payload.
  - Stale-session reconnect: with `--stale-timeout 5`, after the responder
    stopped answering the decoder closed the session, retried at 1s/2s while
    blocked, and reconnected when the responder returned; HTTP `/api/light`
    reached the new shared session.
- The native process used about 4.7 MB working set on Windows with the synthetic
  720p stream.

## Safety notes

- This work is for cameras you own or are authorized to test.
- Do not commit `v360_rtsp.json`, extracted `device_info` rows, QR payloads,
  firmware dumps, or captured private video.
- Keep RTSP/HTTP/ONVIF ports on a trusted LAN; the native server has no
  authentication. This includes ONVIF TCP `8000` and WS-Discovery UDP `3702`.
