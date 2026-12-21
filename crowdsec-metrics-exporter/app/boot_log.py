#!/usr/bin/env python3
#
# crowdsec-metrics-exporter/app/boot_log.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Log source and shared line writer, a leaf module so config and settings_compat can log without the logger."""

from gillbates_logging import LineLog

LOG_SOURCE = "crowdsec_metrics"
LOG = LineLog(LOG_SOURCE)
