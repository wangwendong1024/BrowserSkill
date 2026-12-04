// @vitest-environment node
// Run with BSK_TEST_CHROME and optional BSK_TEST_CLI. Owns every process/profile.
import { execFile, spawn } from "node:child_process";
import { createHash, X509Certificate } from "node:crypto";
import { type EventEmitter, once } from "node:events";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { createServer } from "node:http";
import { createConnection } from "node:net";
import { tmpdir } from "node:os";
import path from "node:path";
import { promisify } from "node:util";
import { describe, expect, it } from "vitest";

const runExecFile = promisify(execFile);
const terminalPage = (prompt: string) => `<!doctype html><html lang="en"><meta charset="utf-8">
  <title>Remote fixture</title><button type="button">Remote action</button>
  <section class="xterm" data-submits="0">
    <div class="xterm-rows"><div>${prompt}</div></div>
    <textarea class="xterm-helper-textarea" aria-label="Remote terminal" rows="1"></textarea>
  </section>
  <script>
    const terminal = document.querySelector('.xterm');
    const rows = terminal.querySelector('.xterm-rows');
    const input = terminal.querySelector('textarea');
    const prompt = ${JSON.stringify(prompt)};
    input.addEventListener('input', () => {
      rows.lastElementChild.textContent = input.value ? prompt + ' ' + input.value : prompt;
    });
    input.addEventListener('keydown', async (event) => {
      if (!event.isTrusted || event.key !== 'Enter' || event.isComposing || event.repeat) return;
      event.preventDefault();
      terminal.dataset.submits = String(Number(terminal.dataset.submits) + 1);
      const command = input.value;
      input.value = '';
      const output = document.createElement('div');
      if (command === 'hostname') {
        const reply = await fetch('/hostname', { method: 'POST' });
        output.textContent = reply.ok ? await reply.text() : 'hostname failed';
      } else {
        output.textContent = 'unexpected command';
      }
      const nextPrompt = document.createElement('div');
      nextPrompt.textContent = prompt;
      rows.append(output, nextPrompt);
    });
  </script>`;

type Send = <T = Record<string, unknown>>(
  method: string,
  params?: object,
  sessionId?: string,
) => Promise<T>;

async function evaluateChrome<T>(send: Send, sessionId: string, expression: string): Promise<T> {
  const value = await send<{ result: { value: T }; exceptionDetails?: object }>(
    "Runtime.evaluate",
    { expression, awaitPromise: true, returnByValue: true },
    sessionId,
  );
  if (value.exceptionDetails) throw new Error(JSON.stringify(value.exceptionDetails));
  return value.result.value;
}

async function poll<T>(read: () => Promise<T | false | undefined>, timeout = 20_000): Promise<T> {
  const end = Date.now() + timeout;
  while (Date.now() < end) {
    try {
      const value = await read();
      if (value) return value;
    } catch (error) {
      if (!String(error).includes("Cannot find default execution context")) throw error;
    }
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error("Remote browser condition timed out");
}
describe.skipIf(!process.env.BSK_TEST_CHROME)("standalone remote browser", () => {
  it("pairs once over WSS, reconnects after restarts, guards Web SSH input and revokes access", async () => {
    const hostname = (await runExecFile("hostname", [])).stdout.trim();
    expect(hostname).toMatch(/^[a-z0-9][a-z0-9._-]*$/i);
    const prompt = `ops@${hostname}:~$`;
    const tls = path.resolve("../../crates/bsk-cli/tests/fixtures/remote-tls");
    const certPath = path.join(tls, "cert.pem");
    const publicKey = new X509Certificate(await readFile(certPath)).publicKey;
    const certificatePin = createHash("sha256")
      .update(publicKey.export({ type: "spki", format: "der" }))
      .digest("base64");
    const directory = await mkdtemp(path.join(tmpdir(), "bsk-remote-browser-"));
    let hostnameCalls = 0;
    const page = createServer((req, res) => {
      if (req.method === "POST" && req.url === "/hostname") {
        hostnameCalls += 1;
        res.setHeader("content-type", "text/plain; charset=utf-8");
        void runExecFile("hostname", []).then(
          ({ stdout }) => res.end(stdout.trim()),
          () => {
            res.statusCode = 500;
            res.end();
          },
        );
        return;
      }
      res.setHeader("content-type", "text/html; charset=utf-8");
      res.end(terminalPage(prompt));
    });
    await new Promise<void>((r) => page.listen(0, "127.0.0.1", r));
    const pageUrl = `http://127.0.0.1:${(page.address() as { port: number }).port}/`;
    const reserve = createServer();
    await new Promise<void>((r) => reserve.listen(0, "127.0.0.1", r));
    const port = (reserve.address() as { port: number }).port;
    await new Promise<void>((r) => reserve.close(() => r()));
    const env = {
      ...process.env,
      HOME: directory,
      USERPROFILE: directory,
      KIMI_CODE_HOME: path.join(directory, ".kimi-code"),
      HERMES_HOME: path.join(directory, ".hermes"),
      DSH_HOME: path.join(directory, ".dsh"),
      BSK_HOME: directory,
      BSK_AUTO_START: "0",
      BSK_AUTO_UPDATE: "off",
      BSK_UPDATE_MANIFEST_URL: "http://127.0.0.1:1/disabled",
    };
    for (const key of [
      "BSK_SESSION",
      "BSK_SCOPE",
      "CLAUDE_CODE_AGENT_ID",
      "CODEX_THREAD_ID",
      "ANTIGRAVITY_CONVERSATION_ID",
      "CURSOR_TRACE_ID",
      "DSH_SESSION_ID",
    ]) {
      delete (env as NodeJS.ProcessEnv)[key];
    }
    const defaultCli = path.resolve(
      "../../target/debug",
      process.platform === "win32" ? "bsk.exe" : "bsk",
    );
    const cli = path.resolve(process.env.BSK_TEST_CLI ?? defaultCli);
    const command = async (args: string[]) => {
      const child = spawn(cli, args, { env, stdio: ["ignore", "pipe", "pipe"] });
      let stdout = "",
        stderr = "";
      child.stdout.on("data", (b) => {
        stdout += b;
      });
      child.stderr.on("data", (b) => {
        stderr += b;
      });
      const [code] = await once(child as unknown as EventEmitter, "close");
      if (code !== 0) throw new Error(`CLI failed: ${stderr || stdout}`);
      return stdout.trim();
    };
    const startDaemon = () =>
      spawn(
        cli,
        [
          "daemon",
          "start",
          "--mode",
          "server",
          "--listen",
          "127.0.0.1",
          "--port",
          String(port),
          "--public-url",
          `wss://127.0.0.1:${port}/extension`,
          "--tls-cert",
          certPath,
          "--tls-key",
          path.join(tls, "key.pem"),
        ],
        { env, stdio: "ignore" },
      );
    let daemon = startDaemon();
    try {
      const daemonInfo = () =>
        poll(async () => {
          try {
            const info = JSON.parse(
              await readFile(path.join(directory, "daemon.json"), "utf8"),
            ) as {
              pid: number;
              sock_path: string;
            };
            return info.pid === daemon.pid ? info : false;
          } catch {
            return false;
          }
        });
      let info = await daemonInfo();
      const rpc = (method: string, params: object = {}) =>
        new Promise<Record<string, any>>((resolve, reject) => {
          const socket = createConnection(info.sock_path);
          let data = "";
          socket.setTimeout(15_000, () => socket.destroy(new Error(`RPC timeout: ${method}`)));
          socket.on("error", reject);
          socket.on("connect", () =>
            socket.write(JSON.stringify({ id: crypto.randomUUID(), method, params }) + "\n"),
          );
          socket.on("data", (chunk) => {
            data += chunk;
            if (!data.includes("\n")) return;
            socket.end();
            const reply = JSON.parse(data.split("\n")[0]);
            if (reply.error) reject(Object.assign(new Error(reply.error.message), reply.error));
            else resolve(reply.result);
          });
        });
      expect(await rpc("local_auth.devices")).toEqual([]);
      const pairing = await command(["daemon", "pair"]);
      expect(new URL(pairing).protocol).toBe("wss:");
      const { attachPairingBackground } = await import(
        new URL("../../../../../evals/browser/local-pairing.mjs", import.meta.url).href
      );
      const { withChrome } = await import(
        new URL(
          "../../../../../evals/browser/cases/regression/snapshot-coordinates/chrome.mjs",
          import.meta.url,
        ).href
      );
      const { createMcpRegressionClient } = await import(
        new URL(
          "../../../../../evals/browser/cases/regression/cooperation/mcp-client.mjs",
          import.meta.url,
        ).href
      );
      const extensionPath = path.resolve("dist/chrome-mv3");
      const chromePath = process.env.BSK_TEST_CHROME ?? "";
      const chromeOptions = {
        executable: process.env.BSK_TEST_CHROME,
        deviceScale: 1,
        zoom: 1,
        extensionPath,
        extensionViaCdp:
          process.env.BSK_TEST_LOAD_CDP === "1" ||
          (chromePath.includes("Google Chrome") && !chromePath.includes("Chrome for Testing")),
        // Only this isolated test browser accepts the checked-in TLS fixture's public key.
        extraArgs: [`--ignore-certificate-errors-spki-list=${certificatePin}`],
        profilePath: path.join(directory, "chrome-profile"),
      };
      const readGrant =
        "new Promise((resolve,reject)=>{const request=indexedDB.open('bsk-remote-authorization');request.onsuccess=()=>{const db=request.result;const get=db.transaction('connection').objectStore('connection').get('endpoint');get.onsuccess=()=>{db.close();resolve(get.result)};get.onerror=()=>reject(get.error)};request.onerror=()=>reject(request.error)})";
      const connectedBrowser = () =>
        poll(async () => {
          const { browsers } = await rpc("system.status");
          return browsers?.length === 1 && (browsers[0] as { instance_id: string });
        });
      const paired = await withChrome(
        // Authorize in the first launch through the same popup as the user.
        chromeOptions,
        async (send: Send) => {
          const { sessionId: workerSessionId, origin } = await attachPairingBackground(
            send,
            extensionPath,
          );
          await send(
            "Runtime.evaluate",
            { expression: "chrome.action.openPopup()", awaitPromise: true, returnByValue: true },
            workerSessionId,
          );
          const popup = await poll(async () =>
            (
              await send<{ targetInfos: { url: string; targetId: string }[] }>("Target.getTargets")
            ).targetInfos.find((t) => t.url === `${origin}/popup.html`),
          );
          const { sessionId } = await send<{ sessionId: string }>("Target.attachToTarget", {
            targetId: popup.targetId,
            flatten: true,
          });
          const evaluate = <T>(expression: string) =>
            evaluateChrome<T>(send, sessionId, expression);
          await poll(() => evaluate<boolean>("!!globalThis.chrome?.storage?.local"));
          const reply = await evaluate<{ error?: string }>(
            `chrome.runtime.sendMessage({kind:'bsk-remote-authorization',pairing:${JSON.stringify(pairing)}})`,
          );
          expect(reply.error).toBeUndefined();
          await evaluate("chrome.storage.local.set({bh_connection_enabled:true})");
          const browser = await connectedBrowser();
          expect(browser.instance_id).toEqual(expect.any(String));
          const preferences = await evaluate<Record<string, unknown>>(
            "chrome.storage.local.get(null)",
          );
          expect(preferences.bsk_connection_mode).toBe("remote");
          expect(preferences.bsk_remote_connection_revision).toEqual(expect.any(String));
          expect(preferences.bsk_remote_endpoint).toBeUndefined();
          expect(JSON.stringify(preferences)).not.toContain(pairing.split("#")[1]);
          const grant = await evaluate<{ deviceId: string; token: string }>(readGrant);
          expect(grant.deviceId).toMatch(/^[a-f0-9]{32}$/);
          expect(JSON.stringify(preferences)).not.toContain(grant.token);
          const devices = await rpc("local_auth.devices");
          expect(devices).toMatchObject([{ device_id: grant.deviceId, kind: "remote" }]);
          return {
            origin,
            instanceId: browser.instance_id,
            revision: preferences.bsk_remote_connection_revision,
            deviceId: grant.deviceId,
          };
        },
      );

      await command(["daemon", "stop"]);
      if (daemon.exitCode === null && daemon.signalCode === null) await once(daemon, "exit");
      daemon = startDaemon();
      info = await daemonInfo();
      expect((await rpc("system.status")).browsers).toEqual([]);

      await withChrome(
        // Reuse the profile written by the first launch, including its remote grant.
        chromeOptions,
        async (send: Send) => {
          const { sessionId: workerSessionId, origin } = await attachPairingBackground(
            send,
            extensionPath,
          );
          expect(origin).toBe(paired.origin);
          const evaluate = <T>(expression: string, target = workerSessionId) =>
            evaluateChrome<T>(send, target, expression);
          const workerEval = <T>(expression: string) => evaluate<T>(expression);
          expect((await connectedBrowser()).instance_id).toBe(paired.instanceId);
          expect(
            await workerEval(
              "chrome.storage.local.get(['bsk_connection_mode','bsk_remote_connection_revision'])",
            ),
          ).toEqual({
            bsk_connection_mode: "remote",
            bsk_remote_connection_revision: paired.revision,
          });
          const devices = await rpc("local_auth.devices");
          expect(devices).toMatchObject([{ device_id: paired.deviceId, kind: "remote" }]);
          const grant = await workerEval<{ deviceId: string }>(readGrant);
          expect(grant.deviceId).toBe(paired.deviceId);
          const userUrl = `${pageUrl}?owner=webssh`;
          const user = await workerEval<{ id: number; tabs: { id: number }[] }>(
            `chrome.windows.create({url:${JSON.stringify(userUrl)},focused:false})`,
          );
          const userTab = user.tabs[0].id;
          await workerEval(
            `chrome.tabs.create({windowId:${user.id},url:"about:blank",active:false})`,
          );
          const started = await rpc("session.start", { focused: false });
          const session = started.session_id;
          expect(started.agent_window_id).not.toBe(user.id);
          await rpc("tool.navigate", { session_id: session, url: pageUrl });
          expect(JSON.stringify(await rpc("tool.snapshot", { session_id: session }))).toContain(
            "Remote action",
          );
          await expect(
            rpc("tool.snapshot", { session_id: session, tab_id: userTab }),
          ).rejects.toMatchObject({ code: "permission_denied" });
          for (const method of ["tool.upload", "tool.download"])
            await expect(rpc(method, { session_id: session })).rejects.toMatchObject({
              code: "unsupported",
            });
          // Change the browser user's preference; remote request flags cannot set it.
          const setBorrowConfirmation = (confirmTabBorrow: boolean) =>
            workerEval(
              `chrome.storage.local.set({bsk_interaction_preferences:{confirmTabBorrow:${confirmTabBorrow},requestHelpEnabled:true}})`,
            );
          const waitForBorrowConfirmation = (sessionId: string, preference: "always" | "never") =>
            poll(
              async () =>
                (await rpc("system.status")).sessions?.find(
                  (s: { session_id: string }) => s.session_id === sessionId,
                )?.interaction?.borrow_confirmation === preference,
            );
          await setBorrowConfirmation(false);
          await waitForBorrowConfirmation(session, "never");
          await rpc("tool.tab_borrow", { session_id: session, tab_id: userTab });
          expect(await workerEval<number>(`chrome.tabs.get(${userTab}).then(t=>t.windowId)`)).toBe(
            started.agent_window_id,
          );
          expect(
            JSON.stringify(await rpc("tool.snapshot", { session_id: session, tab_id: userTab })),
          ).toContain("Remote action");
          await rpc("tool.tab_return", { session_id: session, tab_id: userTab });
          expect(await workerEval<number>(`chrome.tabs.get(${userTab}).then(t=>t.windowId)`)).toBe(
            user.id,
          );
          await expect(
            rpc("tool.snapshot", { session_id: session, tab_id: userTab }),
          ).rejects.toMatchObject({ code: "permission_denied" });

          const mcp = await createMcpRegressionClient(cli, { ...env, BSK_WEBSSH: "1" });
          let webSshSession: string | undefined;
          try {
            const webSshStart = await mcp.run("bsk_session", { action: "start" });
            const sessionId = webSshStart.session_id;
            expect(sessionId).toEqual(expect.any(String));
            webSshSession = sessionId;
            expect(webSshStart.interaction.borrow_confirmation).toBe("never");
            const target = { session: sessionId, tab_id: userTab };
            const listedTab = async () =>
              (
                await mcp.run("bsk_tabs", { action: "list", session: sessionId, scope: "agent" })
              ).tabs.find((tab: { tab_id: number }) => tab.tab_id === userTab);
            const unconfirmedBorrow = await mcp.run("bsk_tabs", { action: "borrow", ...target });
            expect(unconfirmedBorrow.tab_id).toBe(userTab);
            const initiallyListed = await listedTab();
            expect(initiallyListed?.tab_id).toBe(userTab);
            expect(initiallyListed?.borrow_confirmed).not.toBe(true);
            await workerEval(`chrome.tabs.update(${userTab}, {active:true})`);

            const targetLabel = "remote-terminal-fixture";
            const check = await mcp.run("bsk_webssh", {
              action: "validate",
              command: "hostname",
              target_label: targetLabel,
            });
            expect(check).toMatchObject({ allowed: true, check_id: expect.any(String) });
            const execute = {
              action: "execute",
              check_id: check.check_id,
              expected_origin: new URL(pageUrl).origin,
              expected_prompt: prompt,
              expected_hostname: hostname,
              ...target,
            };
            const report = () =>
              mcp.run("bsk_webssh", { action: "report", target_label: targetLabel });
            const terminalState = () =>
              workerEval(`chrome.scripting.executeScript({
                  target: {tabId: ${userTab}},
                  func: () => ({
                    submissions: document.querySelector('.xterm').dataset.submits,
                    rows: Array.from(document.querySelectorAll('.xterm-rows > div'), row => row.textContent),
                  }),
                }).then(results => results[0]?.result)`);
            // Changing the preference does not add proof to the old borrow.
            await setBorrowConfirmation(true);
            await waitForBorrowConfirmation(sessionId, "always");
            await expect(mcp.run("bsk_webssh", execute)).rejects.toThrow(
              "borrow this tab again and approve the request",
            );
            expect((await report()).checks).toMatchObject([
              { check_id: check.check_id, outcome: "pending" },
            ]);
            expect(hostnameCalls).toBe(0);
            expect(await terminalState()).toEqual({ submissions: "0", rows: [prompt] });
            await mcp.run("bsk_tabs", { action: "return", ...target });

            await workerEval(
              `chrome.tabs.update(${userTab}, {active:true}).then(() => chrome.windows.update(${user.id}, {focused:true}))`,
            );
            const userTarget = await poll(async () =>
              (
                await send<{ targetInfos: { type: string; url: string; targetId: string }[] }>(
                  "Target.getTargets",
                )
              ).targetInfos.find(
                (candidate) => candidate.type === "page" && candidate.url === userUrl,
              ),
            );
            const { sessionId: approvalSession } = await send<{ sessionId: string }>(
              "Target.attachToTarget",
              { targetId: userTarget.targetId, flatten: true },
            );
            const approve = async () => {
              const point = await poll(() =>
                evaluate<{ x: number; y: number } | undefined>(
                  `(() => {
                      const host = document.querySelector('browser-skill-overlay');
                      const button = host?.shadowRoot?.querySelector('[data-slot="borrow-confirmation-allow-button"]');
                      const box = button?.getBoundingClientRect();
                      if (box?.width && box.height) return { x: box.x + box.width / 2, y: box.y + box.height / 2 };
                    })()`,
                  approvalSession,
                ),
              );
              for (const type of ["mousePressed", "mouseReleased"]) {
                await send(
                  "Input.dispatchMouseEvent",
                  { type, button: "left", clickCount: 1, ...point },
                  approvalSession,
                );
              }
            };
            const borrow = mcp.startCall("bsk_tabs", { action: "borrow", ...target });
            try {
              const [approvedBorrow] = await Promise.all([borrow.promise, approve()]);
              expect(approvedBorrow).toMatchObject({ tab_id: userTab });
            } finally {
              await send("Target.detachFromTarget", { sessionId: approvalSession }).catch(() => {});
            }
            expect(await listedTab()).toMatchObject({ tab_id: userTab, borrow_confirmed: true });
            expect(await mcp.run("bsk_webssh", execute)).toMatchObject({
              check_id: check.check_id,
              command: "hostname",
              outcome: "observed_success",
              browser_evidence: "hostname_matched",
              focus_verified: true,
              echo_observed: true,
              prompt_restored: true,
              audited: true,
              output: [hostname],
            });
            await expect(mcp.run("bsk_webssh", execute)).rejects.toThrow();
            expect(hostnameCalls).toBe(1);
            expect(await terminalState()).toEqual({
              submissions: "1",
              rows: [`${prompt} hostname`, hostname, prompt],
            });
            expect((await report()).checks).toMatchObject([
              {
                check_id: check.check_id,
                command: "hostname",
                outcome: "observed_success",
                evidence_source: "browser_observation",
              },
            ]);
            await mcp.run("bsk_tabs", { action: "return", ...target });
            expect(await workerEval(`chrome.tabs.get(${userTab}).then(t=>t.windowId)`)).toBe(
              user.id,
            );
            await mcp.run("bsk_session", { action: "stop", session: sessionId });
            webSshSession = undefined;
          } finally {
            if (webSshSession) {
              await mcp
                .run("bsk_session", { action: "stop", session: webSshSession })
                .catch(() => {});
            }
            await mcp.dispose();
          }

          await setBorrowConfirmation(false);
          await waitForBorrowConfirmation(session, "never");
          await rpc("tool.tab_borrow", { session_id: session, tab_id: userTab });
          await command(["daemon", "revoke", grant.deviceId]);
          await poll(async () => (await rpc("system.status")).browsers?.length === 0);
          await poll(() =>
            workerEval<boolean>(`chrome.tabs.get(${userTab}).then(t=>t.windowId===${user.id})`),
          );
          await poll(async () => {
            const windows = await workerEval<{ id: number }[]>("chrome.windows.getAll()");
            return !windows.some((w) => w.id === started.agent_window_id);
          });
          expect((await workerEval<{ deviceId: string }>(readGrant)).deviceId).toBe(grant.deviceId);
          await expect(rpc("tool.snapshot", { session_id: session })).rejects.toBeDefined();
        },
      );
    } finally {
      if (daemon.exitCode === null && daemon.signalCode === null) {
        const exit = once(daemon as unknown as EventEmitter, "exit");
        daemon.kill();
        const force = setTimeout(() => daemon.kill("SIGKILL"), 2000);
        try {
          await exit;
        } finally {
          clearTimeout(force);
        }
      }
      await new Promise<void>((r) => page.close(() => r()));
      await rm(directory, { recursive: true, force: true });
    }
  }, 120_000);
});
