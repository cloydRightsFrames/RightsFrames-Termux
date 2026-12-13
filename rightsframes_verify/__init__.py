# SPDX-FileCopyrightText: 2026 Charlie Loyd
# SPDX-License-Identifier: MIT
"""Independent offline verifier for RightsFrames evidence.

The command is ``rightsframes-verify`` (or ``python -m rightsframes_verify``); the library
entry points are rf_verify.verify_bundle, verify_receipt and verify_consistency. Nothing
here imports RightsFrames itself: only the standard library and ``cryptography``.
"""
__version__ = '0.1.0'
