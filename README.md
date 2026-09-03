# Dustpan

![Status](https://img.shields.io/badge/status-100%25-brightgreen)
![Platform](https://img.shields.io/badge/platform-Windows-blue)
![License](https://img.shields.io/badge/license-MIT-green)

System cleaner without the nag. No subscriptions, no upsells, no bullshit.

## What It Cleans

- **Temp files** - Windows temp, user temp
- **Browser caches** - Chrome, Firefox, Edge, Brave (all profiles, not just Default)
- **App caches** - Discord, Spotify, Teams (new and classic), Slack, Steam, VSCode
- **Dev caches** - npm, pip, yarn, NuGet download caches
- **Windows caches** - Prefetch, font cache, icon cache, GPU shader cache, delivery optimization
- **Logs & dumps** - Windows logs, error reports, crash dumps
- **Thumbnails** - Windows thumbnail cache
- **Recycle bin** - Empty it properly

## Features

- **Scan first** - See what will be deleted and how much space you'll recover
- **Size display** - Shows exactly how many MB/GB each category holds, biggest first
- **Selective cleaning** - Uncheck anything you want to keep; your choices are remembered
- **Honest reporting** - Tells you which apps are running and how many locked files got skipped
- **Admin mode** - Auto-elevates for full system access
- **No nags** - Does the job, that's it

## Install

```bash
pip install customtkinter
```

## Run

```bash
python main.py
```

Will request admin privileges on launch.

## Usage

1. Launch (accepts UAC prompt)
2. Hit "Scan" to see what's cleanable
3. Uncheck anything you want to keep
4. Hit "Clean"
5. Done

## Why This Exists

CCleaner got bloated and naggy. BleachBit is fine but ugly. This is simple, does the job, and respects your time.

## License

MIT
