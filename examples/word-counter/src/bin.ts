#!/usr/bin/env node
// SPDX-FileCopyrightText: 2026 Ekram Alam and the Open Intelligence Protocol contributors
// SPDX-License-Identifier: Apache-2.0

/** The word counter as a command: an MCP server over the standard streams. */

import { serveStdio } from "@modelcontextprotocol/server/stdio";

import { factory } from "./index.ts";

serveStdio(factory);
