#!/usr/bin/env node
// Entry point for the `oid4pay-mcp` CLI.
//
// Two subcommands:
//   register --setup-token <code> [--as-url <url>] [--redirect-uri <url>]
//     (--as-url defaults to OID4PAY_AS_URL, then https://as.oid4pay.com;
//     it must be https)
//     One-shot registration that mints fresh ML-DSA-65 DPoP and
//     private_key_jwt keys (if not already present) and calls
//     /oauth/register. A key file that holds a classical (Ed25519 or
//     P-256) key stops it with an error that says to remove the file
//     and register again.
//   serve [--as-url <url>]
//     Runs the MCP server over stdio. Claude Desktop and other MCP
//     clients connect over stdin/stdout. --as-url names the Authorization
//     Server a first registration through a tool uses; the tools take no
//     AS URL of their own.

import { readFileSync } from "node:fs";

import { Command } from "commander";

import { registerAgentForUser } from "../onboarding.js";
import { runStdio } from "../server/index.js";
import {
  DEFAULT_AS_URL,
  DEFAULT_REDIRECT_URI,
  dataDir,
} from "../server/state.js";
import { requireHttps } from "../lib/netGuard.js";

function packageVersion(): string {
  const pkgUrl = new URL("../../package.json", import.meta.url);
  const pkg = JSON.parse(readFileSync(pkgUrl, "utf8")) as { version: string };
  return pkg.version;
}

function nonEmpty(value: string | undefined): string | undefined {
  return value !== undefined && value.length > 0 ? value : undefined;
}

function buildProgram(): Command {
  const program = new Command();
  program
    .name("oid4pay-mcp")
    .description("OID4Pay MCP server: agent-initiated payments via OID4AC.")
    .version(packageVersion());

  program
    .command("register")
    .description(
      "Register this agent with the OID4Pay AS using a one-shot setup token issued by the Wallet Portal.",
    )
    .requiredOption("--setup-token <code>", "Setup token from the Wallet Portal")
    .option(
      "--as-url <url>",
      "Authorization Server URL (https; default: OID4PAY_AS_URL, then https://as.oid4pay.com)",
    )
    .option(
      "--redirect-uri <url>",
      "Redirect URI the agent uses after consent",
      DEFAULT_REDIRECT_URI,
    )
    .option("--client-name <name>", "Human-readable client label")
    .action(async (opts) => {
      const asUrl: string =
        opts.asUrl ?? nonEmpty(process.env.OID4PAY_AS_URL) ?? DEFAULT_AS_URL;
      requireHttps(asUrl, "--as-url");
      const reg = await registerAgentForUser({
        setupToken: opts.setupToken,
        asUrl,
        storeDir: dataDir(),
        redirectUris: [opts.redirectUri],
        ...(opts.clientName !== undefined ? { clientName: opts.clientName } : {}),
      });
      process.stdout.write(
        `OK registered client_id=${reg.clientId} state_dir=${reg.storeDir}\n`,
      );
    });

  program
    .command("serve")
    .description("Run the MCP server on stdio.")
    .option(
      "--as-url <url>",
      "Authorization Server a first registration through a tool uses (https; default: OID4PAY_AS_URL, then https://as.oid4pay.com)",
    )
    .action(async (opts) => {
      if (opts.asUrl !== undefined) {
        requireHttps(opts.asUrl, "--as-url");
        await runStdio({ asUrl: opts.asUrl });
        return;
      }
      await runStdio();
    });

  return program;
}

const program = buildProgram();
program.parseAsync(process.argv).catch((err: unknown) => {
  process.stderr.write(
    `ERROR oid4pay-mcp: ${(err as Error).message ?? String(err)}\n`,
  );
  process.exit(1);
});
