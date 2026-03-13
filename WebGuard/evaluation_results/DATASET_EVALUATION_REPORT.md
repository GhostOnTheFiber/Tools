# WebGuard Dataset Evaluation Report

Generated: 2026-03-12T14:17:18.177304112+00:00

## Executive Summary

| Metric | Value |
|--------|-------|
| Datasets evaluated | 10 |
| Total lines processed | 331433 |
| Successfully parsed | 104597 |
| Intentionally skipped | 226836 |
| Parse failures | 0 |
| Threats detected | 45779 |
| Total evaluation time | 554.8s |

## Dataset Coverage

| Dataset | Category | Total Lines | Parsed | Skipped | Failed | Parse Rate |
|---------|----------|-------------|--------|---------|--------|------------|
| apache2_cloud_access | HTTP Access | 40286 | 40286 | 0 | 0 | 100.0% |
| apache2_mail_access | HTTP Access | 54339 | 54339 | 0 | 0 | 100.0% |
| apache2_proxy_access | HTTP Access | 4590 | 4590 | 0 | 0 | 100.0% |
| apache2_error | HTTP Error | 12 | 12 | 0 | 0 | 100.0% |
| apache2_proxy_error | HTTP Error | 28 | 28 | 0 | 0 | 100.0% |
| suricata_eve | Network IDS | 227430 | 594 | 226836 | 0 | 100.0% |
| suricata_fast | Network IDS | 55 | 55 | 0 | 0 | 100.0% |
| auth | System Log | 748 | 748 | 0 | 0 | 100.0% |
| syslog | System Log | 1129 | 1129 | 0 | 0 | 100.0% |
| linux_audit | Audit Log | 2816 | 2816 | 0 | 0 | 100.0% |

## Classification Breakdown

| Dataset | Benign | Suspicious | Likely Threat | Confirmed | Unknown | Mean Score |
|---------|--------|------------|---------------|-----------|---------|------------|
| apache2_cloud_access | 11720 | 10747 | 7659 | 10160 | 0 | 0.455 |
| apache2_mail_access | 15264 | 14991 | 18612 | 5472 | 0 | 0.436 |
| apache2_proxy_access | 3742 | 12 | 836 | 0 | 0 | 0.252 |
| apache2_error | 8 | 0 | 4 | 0 | 0 | 0.272 |
| apache2_proxy_error | 28 | 0 | 0 | 0 | 0 | 0.111 |
| suricata_eve | 306 | 248 | 16 | 24 | 0 | 0.220 |
| suricata_fast | 47 | 6 | 0 | 2 | 0 | 0.260 |
| auth | 1 | 1 | 374 | 372 | 0 | 0.697 |
| syslog | 995 | 31 | 40 | 63 | 0 | 0.219 |
| linux_audit | 429 | 242 | 1262 | 883 | 0 | 0.568 |

## Top Threats Across All Datasets

| Dataset | URI/Signature | Score |
|---------|---------------|-------|
| syslog | . IN DS 19036 8 2 49aac11d7b6f6446702e54a1607371607a1a41855200fd2ce1cdde32f24e8f | 0.952 |
| linux_audit | pid=8984 uid=0 auid=0 ses=98 msg='op=PAM:setcred acct="root" exe="/usr/sbin/cron | 0.951 |
| linux_audit | pid=8984 uid=0 auid=0 ses=98 msg='op=PAM:session_open acct="root" exe="/usr/sbin | 0.945 |
| linux_audit | pid=8592 uid=0 auid=0 ses=92 msg='op=PAM:setcred acct="root" exe="/usr/sbin/cron | 0.935 |
| linux_audit | pid=5631 uid=0 auid=0 ses=79 msg='op=PAM:setcred acct="root" exe="/usr/sbin/cron | 0.932 |
| linux_audit | pid=5626 uid=0 auid=0 ses=78 msg='op=PAM:setcred acct="root" exe="/usr/sbin/cron | 0.930 |
| linux_audit | pid=707 uid=0 auid=0 ses=422 msg='op=PAM:setcred acct="root" exe="/usr/sbin/cron | 0.926 |
| linux_audit | pid=8354 uid=0 auid=0 ses=89 msg='op=PAM:setcred acct="root" exe="/usr/sbin/cron | 0.924 |
| linux_audit | pid=5311 uid=0 auid=0 ses=72 msg='op=PAM:setcred acct="root" exe="/usr/sbin/cron | 0.924 |
| linux_audit | pid=30642 uid=0 auid=0 ses=391 msg='op=PAM:setcred acct="root" exe="/usr/sbin/cr | 0.923 |
| linux_audit | pid=10712 uid=0 auid=0 ses=122 msg='op=PAM:setcred acct="root" exe="/usr/sbin/cr | 0.922 |
| suricata_eve | /latest/meta-data/block-device-mapping/ | 0.917 |
| suricata_eve | SURICATA HTTP unable to match response to request | 0.914 |
| suricata_eve | SURICATA HTTP unable to match response to request | 0.914 |
| suricata_fast | SURICATA HTTP unable to match response to request | 0.914 |
| suricata_fast | SURICATA HTTP unable to match response to request | 0.914 |
| syslog | ens3: DHCPv4 address 172.17.130.37/18 via 172.17.128.1 | 0.911 |
| suricata_eve | /2009-04-04/meta-data/block-device-mapping/ | 0.909 |
| suricata_eve | /latest/meta-data/block-device-mapping/root | 0.906 |
| syslog | . IN DS 20326 8 2 e06d44b80b8f1d39a95c0b0d7c65d08458e880409bbc683457104237c7f8ec | 0.903 |

## Learning Progression (Cold vs Warm Pass)

| Dataset | Cold Mean | Warm Mean | Delta | Cold Confirmed | Warm Confirmed | Cold Unknown | Warm Unknown | Learned |
|---------|-----------|-----------|-------|----------------|----------------|--------------|--------------|---------|
| apache2_cloud_access | 0.455 | 0.455 | +0.000 | 10160 | 10160 | 0 | 0 | 0t/0b |
| apache2_mail_access | 0.436 | 0.436 | +0.000 | 5472 | 5472 | 0 | 0 | 0t/0b |
| apache2_proxy_access | 0.252 | 0.252 | +0.000 | 0 | 0 | 0 | 0 | 0t/0b |
| apache2_error | 0.272 | 0.272 | +0.000 | 0 | 0 | 0 | 0 | 0t/0b |
| apache2_proxy_error | 0.111 | 0.111 | +0.000 | 0 | 0 | 0 | 0 | 0t/0b |
| suricata_fast | 0.260 | 0.260 | +0.000 | 2 | 2 | 0 | 0 | 0t/0b |
| auth | 0.697 | 0.697 | +0.000 | 372 | 372 | 0 | 0 | 0t/0b |
| syslog | 0.219 | 0.219 | +0.000 | 63 | 63 | 0 | 0 | 0t/0b |
| linux_audit | 0.568 | 0.568 | +0.000 | 883 | 883 | 0 | 0 | 0t/0b |

## Suricata Agreement Analysis

| Metric | Value |
|--------|-------|
| Suricata alerts | 55 |
| Both agree (threat) | 2 |
| WebGuard missed | 53 |
| WebGuard extra findings | 38 |
| Agreement rate | 3.6% |

## System Performance

| Dataset | Format | Duration (ms) | Throughput (lines/sec) |
|---------|--------|---------------|----------------------|
| apache2_cloud_access | HTTP Access | 52970 | 761 |
| apache2_mail_access | HTTP Access | 65528 | 829 |
| apache2_proxy_access | HTTP Access | 2674 | 1716 |
| apache2_error | HTTP Error | 17 | 698 |
| apache2_proxy_error | HTTP Error | 19 | 1464 |
| suricata_eve | Network IDS | 26577 | 22 |
| suricata_fast | Network IDS | 49 | 1128 |
| auth | System Log | 484 | 1546 |
| syslog | System Log | 668 | 1691 |
| linux_audit | Audit Log | 3746 | 752 |

