"use client";

import { useRef, useState } from "react";
import * as ed from "@noble/ed25519";
import { sha256 } from "@noble/hashes/sha2.js";
import {
  payloadSigningMessage,
  sha256Hex,
  signMessage,
} from "@/lib/crypto";
import { parseResultsCsv } from "@/lib/csvResults";
import {
  buildPayloadText,
  randomHex32,
  type StudentInput,
} from "@/lib/publishInput";
import { getKeyByRole, loadTrustedKeys } from "@/lib/trustedKeys";

interface SubjectRow {
  code: string;
  max: string;
  score: string;
  absent: boolean;
}

interface PublishFinding {
  code: string;
  seq?: number;
}

const HEX_64_REGEX = /^[0-9a-f]{64}$/;

export default function PublishPage() {
  const [adminPassword, setAdminPassword] = useState("");
  const [privateKeyHex, setPrivateKeyHex] = useState<string | null>(null);
  const [keyStatus, setKeyStatus] = useState<string>("");
  const [keyError, setKeyError] = useState<string>("");
  const keyFileInputRef = useRef<HTMLInputElement | null>(null);

  // Single result form state
  const [roll, setRoll] = useState("");
  const [name, setName] = useState("");
  const [exam, setExam] = useState("");
  const [rows, setRows] = useState<SubjectRow[]>([
    { code: "", max: "100", score: "", absent: false },
  ]);

  // CSV state
  const [csvStudents, setCsvStudents] = useState<StudentInput[]>([]);
  const [csvErrors, setCsvErrors] = useState<string[]>([]);
  const [csvLoaded, setCsvLoaded] = useState(false);

  // Submission state
  const [isPublishing, setIsPublishing] = useState(false);
  const [statusMessage, setStatusMessage] = useState<string>("");
  const [errorMessage, setErrorMessage] = useState<string>("");
  const [findings, setFindings] = useState<PublishFinding[]>([]);

  async function handleKeyFileChange(
    e: React.ChangeEvent<HTMLInputElement>
  ): Promise<void> {
    setKeyStatus("");
    setKeyError("");
    setPrivateKeyHex(null);

    const file = e.target.files?.[0];
    if (!file) return;

    try {
      const raw = (await file.text()).trim();
      if (!HEX_64_REGEX.test(raw)) {
        setKeyError("Key must be exactly 64 lowercase hex characters.");
        return;
      }

      const privBytes = ed.etc.hexToBytes(raw);
      const pubBytes = await ed.getPublicKeyAsync(privBytes);
      const derivedPubHex = ed.etc.bytesToHex(pubBytes);
      const keyIdFromHex = sha256Hex(derivedPubHex).slice(0, 16);
      const keyIdFromBytes = ed.etc.bytesToHex(sha256(pubBytes)).slice(0, 16);

      const trustedPublisher = getKeyByRole("publisher");
      const matchesKeyId =
        keyIdFromHex === trustedPublisher.keyId ||
        keyIdFromBytes === trustedPublisher.keyId;

      if (
        derivedPubHex !== trustedPublisher.publicKey ||
        !matchesKeyId
      ) {
        setKeyError("This is not the trusted publisher key");
        return;
      }

      setPrivateKeyHex(raw);
      setKeyStatus("Key loaded");
    } catch {
      setKeyError("Failed to read or verify publisher key.");
    }
  }

  function handleClearKey(): void {
    setPrivateKeyHex(null);
    setKeyStatus("");
    setKeyError("");
    if (keyFileInputRef.current) {
      keyFileInputRef.current.value = "";
    }
  }

  function handleAddRow(): void {
    setRows((prev) => [
      ...prev,
      { code: "", max: "100", score: "", absent: false },
    ]);
  }

  function handleRemoveRow(index: number): void {
    setRows((prev) => prev.filter((_, i) => i !== index));
  }

  function handleRowChange(
    index: number,
    patch: Partial<SubjectRow>
  ): void {
    setRows((prev) =>
      prev.map((row, i) => (i === index ? { ...row, ...patch } : row))
    );
  }

  async function handleCsvFileChange(
    e: React.ChangeEvent<HTMLInputElement>
  ): Promise<void> {
    setCsvStudents([]);
    setCsvErrors([]);
    setCsvLoaded(false);

    const file = e.target.files?.[0];
    if (!file) return;

    const text = await file.text();
    const parsed = parseResultsCsv(text);
    setCsvStudents(parsed.students);
    setCsvErrors(parsed.errors);
    setCsvLoaded(true);
  }

  async function publishStudents(students: StudentInput[]): Promise<void> {
    setStatusMessage("");
    setErrorMessage("");
    setFindings([]);

    if (!privateKeyHex) {
      setErrorMessage("Load the trusted publisher key first.");
      return;
    }
    if (!adminPassword) {
      setErrorMessage("Enter the admin password.");
      return;
    }

    setIsPublishing(true);
    try {
      const { ledgerId } = loadTrustedKeys();
      const publisherKey = getKeyByRole("publisher");

      const items = [];
      for (const student of students) {
        const payloadText = buildPayloadText(ledgerId, student, randomHex32);
        const sig = await signMessage(
          payloadSigningMessage(payloadText),
          privateKeyHex
        );
        items.push({
          payloadText,
          signatures: [{ keyId: publisherKey.keyId, sig }],
        });
      }

      const response = await fetch("/api/publish", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "x-admin-password": adminPassword,
        },
        body: JSON.stringify({ items }),
      });

      const data = (await response.json()) as {
        firstSeq?: number;
        lastSeq?: number;
        count?: number;
        error?: string;
        findings?: PublishFinding[];
      };

      if (!response.ok) {
        setErrorMessage(data.error ?? `Request failed (${response.status})`);
        if (response.status === 409 && Array.isArray(data.findings)) {
          setFindings(data.findings);
        }
        return;
      }

      setStatusMessage(
        `Published ${data.count} results, seq ${data.firstSeq} to ${data.lastSeq}`
      );
    } catch (err) {
      setErrorMessage(
        err instanceof Error ? err.message : "Failed to publish results."
      );
    } finally {
      setIsPublishing(false);
    }
  }

  async function handlePublishSingle(e: React.FormEvent): Promise<void> {
    e.preventDefault();
    setStatusMessage("");
    setErrorMessage("");
    setFindings([]);

    if (rows.length === 0) {
      setErrorMessage("Add at least one subject row.");
      return;
    }

    const marks: [string, number | null, number][] = [];
    for (let i = 0; i < rows.length; i++) {
      const row = rows[i];
      const maxNum = Number(row.max);
      if (!Number.isInteger(maxNum) || maxNum < 1 || maxNum > 1000) {
        setErrorMessage(`Row ${i + 1}: max must be an integer 1-1000.`);
        return;
      }
      if (row.absent) {
        marks.push([row.code, null, maxNum]);
      } else {
        if (row.score.trim() === "") {
          setErrorMessage(`Row ${i + 1}: enter a score or mark Absent.`);
          return;
        }
        const scoreNum = Number(row.score);
        if (
          !Number.isInteger(scoreNum) ||
          scoreNum < 0 ||
          scoreNum > maxNum
        ) {
          setErrorMessage(
            `Row ${i + 1}: score must be an integer 0-${maxNum}.`
          );
          return;
        }
        marks.push([row.code, scoreNum, maxNum]);
      }
    }

    await publishStudents([
      {
        roll,
        name,
        exam,
        marks,
      },
    ]);
  }

  const canPublish = Boolean(privateKeyHex) && adminPassword.length > 0 && !isPublishing;

  return (
    <main className="mx-auto max-w-3xl space-y-6 p-6">
      <h1 className="text-2xl font-semibold">Publish Exam Results</h1>

      {/* 1. Setup Box */}
      <section className="space-y-4 rounded border p-4">
        <h2 className="text-lg font-medium">1. Setup</h2>

        <div className="space-y-1">
          <label className="block text-sm font-medium" htmlFor="admin-password">
            Admin Password
          </label>
          <input
            id="admin-password"
            type="password"
            value={adminPassword}
            onChange={(e) => setAdminPassword(e.target.value)}
            autoComplete="off"
            className="w-full rounded border px-3 py-1.5 text-sm"
          />
        </div>

        <div className="space-y-2">
          <label className="block text-sm font-medium" htmlFor="publisher-key">
            Publisher Private Key (.hex)
          </label>
          <div className="flex flex-wrap items-center gap-3">
            <input
              ref={keyFileInputRef}
              id="publisher-key"
              type="file"
              accept=".hex,text/plain"
              onChange={handleKeyFileChange}
              className="text-sm"
            />
            <button
              type="button"
              onClick={handleClearKey}
              className="rounded border px-3 py-1 text-sm"
            >
              Clear key
            </button>
          </div>
          {keyStatus && (
            <p className="text-sm font-medium text-green-700">{keyStatus}</p>
          )}
          {keyError && (
            <p className="text-sm font-medium text-red-700">{keyError}</p>
          )}
        </div>
      </section>

      {/* 2. Single Result Form */}
      <section className="space-y-4 rounded border p-4">
        <h2 className="text-lg font-medium">2. Single Result</h2>
        <form onSubmit={handlePublishSingle} className="space-y-4">
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
            <div>
              <label className="block text-sm font-medium" htmlFor="roll">
                Roll
              </label>
              <input
                id="roll"
                type="text"
                value={roll}
                onChange={(e) => setRoll(e.target.value)}
                className="w-full rounded border px-2 py-1 text-sm"
                required
              />
            </div>
            <div>
              <label className="block text-sm font-medium" htmlFor="name">
                Name
              </label>
              <input
                id="name"
                type="text"
                value={name}
                onChange={(e) => setName(e.target.value)}
                className="w-full rounded border px-2 py-1 text-sm"
                required
              />
            </div>
            <div>
              <label className="block text-sm font-medium" htmlFor="exam">
                Exam
              </label>
              <input
                id="exam"
                type="text"
                value={exam}
                onChange={(e) => setExam(e.target.value)}
                className="w-full rounded border px-2 py-1 text-sm"
                required
              />
            </div>
          </div>

          <div className="space-y-2">
            <table className="w-full border-collapse text-sm">
              <thead>
                <tr className="border-b text-left">
                  <th className="py-1 pr-2">Subject Code</th>
                  <th className="py-1 pr-2">Max</th>
                  <th className="py-1 pr-2">Score</th>
                  <th className="py-1 pr-2">Absent</th>
                  <th className="py-1"></th>
                </tr>
              </thead>
              <tbody>
                {rows.map((row, idx) => (
                  <tr key={idx} className="border-b">
                    <td className="py-1 pr-2">
                      <input
                        type="text"
                        value={row.code}
                        onChange={(e) =>
                          handleRowChange(idx, { code: e.target.value })
                        }
                        placeholder="CS101"
                        className="w-full rounded border px-2 py-1"
                        required
                      />
                    </td>
                    <td className="py-1 pr-2">
                      <input
                        type="number"
                        min={1}
                        max={1000}
                        value={row.max}
                        onChange={(e) =>
                          handleRowChange(idx, { max: e.target.value })
                        }
                        className="w-24 rounded border px-2 py-1"
                        required
                      />
                    </td>
                    <td className="py-1 pr-2">
                      <input
                        type="number"
                        min={0}
                        value={row.absent ? "" : row.score}
                        disabled={row.absent}
                        onChange={(e) =>
                          handleRowChange(idx, { score: e.target.value })
                        }
                        className="w-24 rounded border px-2 py-1 disabled:bg-gray-100"
                      />
                    </td>
                    <td className="py-1 pr-2">
                      <input
                        type="checkbox"
                        checked={row.absent}
                        onChange={(e) =>
                          handleRowChange(idx, {
                            absent: e.target.checked,
                            score: e.target.checked ? "" : row.score,
                          })
                        }
                      />
                    </td>
                    <td className="py-1">
                      {rows.length > 1 && (
                        <button
                          type="button"
                          onClick={() => handleRemoveRow(idx)}
                          className="rounded border px-2 py-0.5 text-xs"
                        >
                          Remove
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>

            <button
              type="button"
              onClick={handleAddRow}
              className="rounded border px-3 py-1 text-sm"
            >
              Add subject
            </button>
          </div>

          <button
            type="submit"
            disabled={!canPublish}
            className="rounded bg-black px-4 py-1.5 text-sm text-white disabled:opacity-50"
          >
            Publish this result
          </button>
        </form>
      </section>

      {/* 3. CSV Box */}
      <section className="space-y-4 rounded border p-4">
        <h2 className="text-lg font-medium">3. Batch CSV</h2>
        <div>
          <input
            type="file"
            accept=".csv,text/csv"
            onChange={handleCsvFileChange}
            className="text-sm"
          />
        </div>

        {csvLoaded && (
          <div className="space-y-2 text-sm">
            <p>Students found: {csvStudents.length}</p>
            {csvErrors.length > 0 && (
              <ul className="list-disc space-y-1 pl-5 text-red-700">
                {csvErrors.map((err, i) => (
                  <li key={i}>{err}</li>
                ))}
              </ul>
            )}
            {csvErrors.length === 0 && csvStudents.length > 0 && (
              <button
                type="button"
                disabled={!canPublish || csvStudents.length > 500}
                onClick={() => publishStudents(csvStudents)}
                className="rounded bg-black px-4 py-1.5 text-sm text-white disabled:opacity-50"
              >
                Publish {csvStudents.length} results
              </button>
            )}
          </div>
        )}
      </section>

      {/* 4. Response Output */}
      {(statusMessage || errorMessage) && (
        <section className="rounded border p-4 text-sm">
          {statusMessage && (
            <p className="font-medium text-green-700">{statusMessage}</p>
          )}
          {errorMessage && (
            <div className="space-y-2 text-red-700">
              <p className="font-medium">{errorMessage}</p>
              {findings.length > 0 && (
                <ul className="list-disc pl-5">
                  {findings.map((f, idx) => (
                    <li key={idx}>
                      {f.code}
                      {f.seq !== undefined ? ` (seq ${f.seq})` : ""}
                    </li>
                  ))}
                </ul>
              )}
            </div>
          )}
        </section>
      )}
    </main>
  );
}
