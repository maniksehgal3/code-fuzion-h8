"use client";

import { useState } from "react";
import type { AuditFinding, AuditReport } from "@/lib/audit";

function describeFinding(finding: AuditFinding): string {
  const seqLabel = finding.seq !== undefined ? String(finding.seq) : "?";
  switch (finding.code) {
    case "ENTRY_EDITED":
      return `ledger entry ${seqLabel} was changed after it was signed`;
    case "BAD_REGISTRY_SIG":
      return `the registry signature on entry ${seqLabel} is invalid`;
    case "CHAIN_BREAK":
      return `entry ${seqLabel} no longer links to the entry before it`;
    case "ENTRY_MISSING":
      return `ledger entry ${seqLabel} is missing`;
    case "DB_EDITED_RESULT":
      return `the stored result differs from what the ledger says (${finding.field ?? "unknown field"})`;
    case "RESULT_MISSING":
      return "a published result has no row in the results table";
    case "RESULT_ORPHAN":
      return "a results row exists that was never published";
    default:
      return `${finding.code}: ${finding.detail}`;
  }
}

export default function AuditPage() {
  const [adminPassword, setAdminPassword] = useState("");
  const [isRunning, setIsRunning] = useState(false);
  const [errorMessage, setErrorMessage] = useState("");
  const [report, setReport] = useState<AuditReport | null>(null);

  async function handleRunAudit(e: React.FormEvent): Promise<void> {
    e.preventDefault();
    setErrorMessage("");
    setReport(null);
    setIsRunning(true);

    try {
      const response = await fetch("/api/audit", {
        method: "GET",
        headers: {
          "x-admin-password": adminPassword,
        },
      });

      if (response.status === 401) {
        setErrorMessage("Wrong admin password");
        return;
      }

      const data = (await response.json()) as AuditReport & { error?: string };
      if (!response.ok) {
        setErrorMessage(data.error ?? `Request failed (${response.status})`);
        return;
      }

      setReport(data);
    } catch (err) {
      setErrorMessage(
        err instanceof Error ? err.message : "Failed to run audit."
      );
    } finally {
      setIsRunning(false);
    }
  }

  return (
    <main className="mx-auto max-w-4xl space-y-6 p-6">
      <h1 className="text-2xl font-semibold">Ledger Audit</h1>

      <form
        onSubmit={handleRunAudit}
        className="flex flex-wrap items-end gap-3 rounded border p-4"
      >
        <div className="min-w-64 flex-1 space-y-1">
          <label
            className="block text-sm font-medium"
            htmlFor="audit-admin-password"
          >
            Admin Password
          </label>
          <input
            id="audit-admin-password"
            type="password"
            value={adminPassword}
            onChange={(e) => setAdminPassword(e.target.value)}
            autoComplete="off"
            className="w-full rounded border px-3 py-1.5 text-sm"
          />
        </div>
        <button
          type="submit"
          disabled={isRunning || adminPassword.length === 0}
          className="rounded bg-black px-4 py-1.5 text-sm text-white disabled:opacity-50"
        >
          {isRunning ? "Running..." : "Run audit"}
        </button>
      </form>

      {errorMessage && (
        <div className="rounded border border-red-400 bg-red-50 p-4 text-sm font-medium text-red-800">
          {errorMessage}
        </div>
      )}

      {report && report.ok && (
        <div className="rounded border-2 border-green-600 bg-green-50 p-6 text-green-900">
          <p className="text-2xl font-bold">AUDIT OK</p>
          <p className="mt-2 text-sm">
            Entries: {report.entryCount} | Results: {report.resultCount}
          </p>
        </div>
      )}

      {report && !report.ok && (
        <div className="space-y-4 rounded border-2 border-red-600 bg-red-50 p-6 text-red-900">
          <div>
            <p className="text-2xl font-bold">TAMPERING DETECTED</p>
            <p className="mt-1 text-sm">
              Entries: {report.entryCount} | Results: {report.resultCount} |
              Findings: {report.findings.length}
            </p>
          </div>

          <div className="overflow-x-auto bg-white">
            <table className="w-full border-collapse text-left text-sm text-black">
              <thead>
                <tr className="border-b bg-gray-100">
                  <th className="p-2">Code</th>
                  <th className="p-2">Seq</th>
                  <th className="p-2">Field</th>
                  <th className="p-2">Expected</th>
                  <th className="p-2">Found</th>
                  <th className="p-2">Meaning</th>
                </tr>
              </thead>
              <tbody>
                {report.findings.map((finding, idx) => (
                  <tr key={idx} className="border-b align-top">
                    <td className="p-2 font-mono font-medium">
                      {finding.code}
                    </td>
                    <td className="p-2">{finding.seq ?? "-"}</td>
                    <td className="p-2 font-mono">{finding.field ?? "-"}</td>
                    <td className="p-2 font-mono break-all">
                      {finding.expected ?? "-"}
                    </td>
                    <td className="p-2 font-mono break-all">
                      {finding.found ?? "-"}
                    </td>
                    <td className="p-2">{describeFinding(finding)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </main>
  );
}
