import Link from "next/link";

export default function Home() {
  return (
    <main className="flex min-h-screen flex-col items-center justify-center p-8 gap-4">
      <h1 className="text-3xl font-bold">H8 Result Ledger</h1>
      <p>
        <Link
          href="/verify"
          className="text-blue-600 underline hover:text-blue-800"
        >
          Verify Result
        </Link>
      </p>
    </main>
  );
}
