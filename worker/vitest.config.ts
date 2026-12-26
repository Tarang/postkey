import { defineConfig } from "vitest/config";
import { cloudflareTest } from "@cloudflare/vitest-plugin";
import { generateBootstrapBundle } from "./scripts/postkey-admin.js";

const testBootstrap = generateBootstrapBundle("postkey-test-worker");

export default defineConfig({
  test: {
    testTimeout: 30_000,
    fileParallelism: false,
    maxWorkers: 1,
  },
  plugins: [
    cloudflareTest({
      wrangler: { configPath: "./wrangler.toml" },
      miniflare: {
        compatibilityFlags: ["nodejs_compat", "webcrypto_modern_algorithms", "fetch_redirect_error"],
        bindings: {
          WORKER_ID: testBootstrap.worker_id,
          WORKER_ED25519_PRIVATE_KEY: testBootstrap.secrets.WORKER_ED25519_PRIVATE_KEY,
          WORKER_MLDSA65_PRIVATE_KEY: testBootstrap.secrets.WORKER_MLDSA65_PRIVATE_KEY,
          WORKER_ED25519_PUBLIC_KEY: testBootstrap.secrets.WORKER_ED25519_PUBLIC_KEY,
          WORKER_MLDSA65_PUBLIC_KEY: testBootstrap.secrets.WORKER_MLDSA65_PUBLIC_KEY,
          BOOTSTRAP_SECRET: testBootstrap.secrets.BOOTSTRAP_SECRET,
          DCR_ENABLED: "false",
          APNS_USE_SANDBOX: "true",
          MAX_DAILY_USD_MICROS: "500000000",
          FINALITY_CONFIRMATIONS: "3",
          POSTKEY_ACCOUNT_FACTORY_ADDRESS: "0x1111111111111111111111111111111111111111",
          POSTKEY_ACCOUNT_FACTORY_V2_ADDRESS: "0x3333333333333333333333333333333333333333",
          POSTKEY_LEDGER_CHAIN_ID: "84532",
          SWAP_GUARD_ADDRESS: "0x5555555555555555555555555555555555555555",
          // Fast-fail localhost RPCs in offline Vitest tests so tests never stall on external networks
          BASE_SEPOLIA_RPC_URL: "http://127.0.0.1:1",
          ARBITRUM_SEPOLIA_RPC_URL: "http://127.0.0.1:1",
          BASE_MAINNET_RPC_URL: "http://127.0.0.1:1",
          ARBITRUM_MAINNET_RPC_URL: "http://127.0.0.1:1",
        },
      },
    }),
  ],
});
