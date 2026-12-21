#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# ╔══════════════════════════════════════════════════════════════════════════╗
# ║   Tool      : OCryptSim — Ransomware Behavior Simulator                 ║
# ║   Category  : OAttack / Purple Team / Detection Testing                ║
# ║   Purpose   : Safe, non-destructive ransomware chain emulation          ║
# ║               for EDR / XDR / SIEM detection testing and                ║
# ║               incident response drills.                                 ║
# ║   Developer : khaled.s.haddad                                           ║
# ║   Website   : owlsec.org                                                ║
# ║   Version   : v1.0                                                      ║
# ║   Year      : 2026                                                      ║
# ║                                                                         ║
# ║   ⚠  AUTHORISED DETECTION / PURPLE-TEAM TESTING USE ONLY               ║
# ║   ⚠  /tmp sandbox ONLY · dry-run by default · refuses real paths       ║
# ║   ⚠  No real encryption ever occurs (plain-text fake files only).      ║
# ║   ⚠  All destructive commands are LOGGED ONLY — never executed.         ║
# ╚══════════════════════════════════════════════════════════════════════════╝

from .entry_point import main
