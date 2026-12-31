# Java / adb integration test

`AdbKeyboxUploadTest` (JUnit 5) validates a local `keybox.xml` and uploads it to a connected Android device:

1. checks `adb version` and an authorized device (`adb devices` / `get-state`);
2. pushes the keybox to `/data/local/tmp/keybox-sentinel-upload.xml`;
3. via `su -c`, backs up an existing `/data/adb/tricky_store/keybox.xml` once to `keybox.xml.bak`, copies the new file, sets `root:root` / `644`, removes the temp file;
4. compares `sha256sum` on the device with the local file.

The upload test only runs when `RUN_ADB_UPLOAD_TEST=true`; otherwise it is skipped. The availability test skips automatically when `adb` is missing or no device is connected.

## Requirements

- Java 17+ and Maven
- `adb` on PATH or `ADB=/path/to/adb`
- Device with USB debugging authorized and root (`su` available, e.g. Magisk/KernelSU/APatch)
- A local `keybox.xml` already validated by `scripts/keybox_verify.py`

## Run

```bash
cd java

# just check adb/device availability (skips cleanly if none)
mvn test

# actually push a keybox to the device
KEYBOX_XML=/mnt/d/Downloads/keybox.xml \
ANDROID_SERIAL=<device-serial> \
RUN_ADB_UPLOAD_TEST=true \
mvn test
```

Optional variables:

| Variable | Default | Meaning |
|---|---|---|
| `ADB` | `adb` | adb executable |
| `ANDROID_SERIAL` | first authorized device | target device |
| `KEYBOX_XML` | `/mnt/d/Downloads/keybox.xml` | local keybox path (or `-Dkeybox.xml=...`) |
| `DEVICE_KEYBOX_PATH` | `/data/adb/tricky_store/keybox.xml` | remote path |
| `SU_BIN` | `su` | root helper used in `adb shell` |
| `RUN_ADB_UPLOAD_TEST` | unset | must be `true` to write on device |

## After upload

- Restart TrickyStore / clear Play Integrity cache or reboot for the new keybox to take effect.
- To restore the previous keybox:

```bash
adb -s <serial> shell su -c 'cp /data/adb/tricky_store/keybox.xml.bak /data/adb/tricky_store/keybox.xml'
```

The test does not reboot or clear app caches automatically.

## Manual shell alternative

`scripts/push_keybox_adb.sh <keybox.xml> [serial]` performs the same push/backup/checksum steps without Java.
