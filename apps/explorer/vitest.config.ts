// SPDX-FileCopyrightText: 2026 Ekram Alam and the Open Intelligence Protocol contributors
// SPDX-License-Identifier: Apache-2.0

import { defineProject } from "vitest/config";

import { sourceAliases } from "../../scripts/lib/source-aliases.ts";
import { testTimeouts } from "../../scripts/lib/test-timeouts.ts";

export default defineProject({
  // Tests run against each package's source, so nothing needs building first.
  resolve: { alias: sourceAliases },
  test: {
    name: "@oip/explorer",
    environment: "node",
    include: ["test/**/*.test.{ts,tsx}"],
    ...testTimeouts,
    benchmark: { include: ["bench/**/*.bench.ts"] },
  },
});
