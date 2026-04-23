# Dustpan

![Status](https://img.shields.io/badge/status-100%25-brightgreen)
![Platform](https://img.shields.io/badge/platform-Windows-blue)
![License](https://img.shields.io/badge/license-MIT-green)

System cleaner without the nag. No subscriptions, no upsells, no bullshit.

## What It Cleans

- **Temp files** - Windows temp, user temp
- **Browser data** - Cache, cookies, history (Chrome, Firefox, Edge)
- **Windows caches** - Prefetch, font cache, icon cache
- **Logs** - Windows event logs, application logs
- **Thumbnails** - Windows thumbnail cache
- **Recycle bin** - Empty it properly

## Features

- **Scan first** - See what will be deleted and how much space you'll recover
- **Size display** - Shows exactly how many MB/GB each category holds
- **Selective cleaning** - Uncheck anything you want to keep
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
