---
name: iOS Jailbreak & TLS Bypass
description: Playbook for bypassing iOS jailbreak checks and TLS pinning using ObjC runtime and native Security framework hooks.
category: Evasion
platform: iOS
tags: ios, jailbreak, objc, sectrust, nsurlsession, tls, ssl
---
# iOS Jailbreak & TLS Bypass Playbook

## Verification
- Always check `if (ObjC.available)` before referencing `ObjC.classes`.

## Jailbreak Bypass Hooks
- Hook `NSFileManager` `- fileExistsAtPath:` to return `0` for `/Applications/Cydia.app`, `/Library/MobileSubstrate/MobileSubstrate.dylib`, `/bin/bash`, `/usr/sbin/sshd`, `/etc/apt`, `/private/var/lib/apt/`.
- Hook `UIApplication` `- canOpenURL:` to return `0` for `cydia://`, `sileo://`, `zbra://`.
- Hook `libSystem.B.dylib` `stat`, `lstat`, and `fork` (return `-1` for `fork`).

## TLS Pinning Bypass Hooks
- Hook `SecTrustEvaluate` and `SecTrustEvaluateWithError` in `Security` framework to set trusted result and return `errSecSuccess` (`0`) / `true`.
- For apps using custom `NSURLSessionDelegate`, inspect `- URLSession:didReceiveChallenge:completionHandler:` and invoke completion handler with `NSURLSessionAuthChallengeUseCredential`.
