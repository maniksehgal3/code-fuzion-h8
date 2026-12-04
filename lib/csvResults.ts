import Papa from "papaparse";
import type { StudentInput } from "@/lib/publishInput";

interface SubjectColumn {
  header: string;
  code: string;
  max: number;
  index: number;
}

/**
 * Parses a CSV of student exam results.
 * Format: roll,name,exam,CODE1/MAX1,CODE2/MAX2,...
 * Returns { students: [], errors } whenever any validation error is found.
 */
export function parseResultsCsv(text: string): {
  students: StudentInput[];
  errors: string[];
} {
  const errors: string[] = [];

  if (typeof text !== "string" || text.trim().length === 0) {
    return { students: [], errors: ["CSV file is empty."] };
  }

  const parsed = Papa.parse<string[]>(text, {
    header: false,
    skipEmptyLines: false,
  });

  if (parsed.errors.length > 0) {
    for (const err of parsed.errors) {
      errors.push(`CSV parse error: ${err.message}`);
    }
    return { students: [], errors };
  }

  // Filter out fully empty lines
  const nonEmptyRows = parsed.data.filter(
    (row) => Array.isArray(row) && row.some((cell) => cell.trim() !== "")
  );

  if (nonEmptyRows.length === 0) {
    return { students: [], errors: ["CSV file is empty."] };
  }

  const headerRow = nonEmptyRows[0].map((h) => h.trim());
  const dataRows = nonEmptyRows.slice(1);

  if (
    headerRow.length < 4 ||
    headerRow[0] !== "roll" ||
    headerRow[1] !== "name" ||
    headerRow[2] !== "exam"
  ) {
    errors.push(
      'Header must start with "roll,name,exam" followed by at least one "CODE/MAX" subject column.'
    );
    return { students: [], errors };
  }

  const subjectCols: SubjectColumn[] = [];
  const seenCodes = new Set<string>();

  for (let colIdx = 3; colIdx < headerRow.length; colIdx++) {
    const header = headerRow[colIdx];
    const parts = header.split("/");
    if (parts.length !== 2) {
      errors.push(
        `Invalid subject header "${header}": must be formatted as CODE/MAX.`
      );
      continue;
    }

    const code = parts[0].trim();
    const maxStr = parts[1].trim();

    if (code.length === 0 || code.length > 20 || code !== parts[0]) {
      errors.push(
        `Invalid subject code in header "${header}": must be 1-20 characters without extra spaces.`
      );
      continue;
    }

    if (!/^\d+$/.test(maxStr)) {
      errors.push(
        `Invalid max marks in header "${header}": must be an integer between 1 and 1000.`
      );
      continue;
    }

    const max = Number(maxStr);
    if (!Number.isSafeInteger(max) || max < 1 || max > 1000) {
      errors.push(
        `Invalid max marks in header "${header}": must be an integer between 1 and 1000.`
      );
      continue;
    }

    if (seenCodes.has(code)) {
      errors.push(`Duplicate subject header "${code}".`);
      continue;
    }
    seenCodes.add(code);

    subjectCols.push({ header, code, max, index: colIdx });
  }

  if (dataRows.length === 0) {
    errors.push("CSV file contains no student data rows.");
  }

  if (dataRows.length > 500) {
    errors.push(`CSV file exceeds maximum of 500 rows (got ${dataRows.length}).`);
  }

  if (errors.length > 0) {
    return { students: [], errors };
  }

  const students: StudentInput[] = [];
  const seenRollExam = new Set<string>();

  for (let r = 0; r < dataRows.length; r++) {
    const row = dataRows[r];
    const rowNum = r + 1;

    if (row.length !== headerRow.length) {
      errors.push(
        `Row ${rowNum}: expected ${headerRow.length} columns, got ${row.length}.`
      );
      continue;
    }

    const roll = (row[0] ?? "").trim();
    const name = (row[1] ?? "").trim();
    const exam = (row[2] ?? "").trim();

    if (roll.length === 0) {
      errors.push(`Row ${rowNum}, column "roll": value is blank.`);
    }
    if (name.length === 0) {
      errors.push(`Row ${rowNum}, column "name": value is blank.`);
    }
    if (exam.length === 0) {
      errors.push(`Row ${rowNum}, column "exam": value is blank.`);
    }

    if (roll.length > 0 && exam.length > 0) {
      const rollExamKey = `${roll}|${exam}`;
      if (seenRollExam.has(rollExamKey)) {
        errors.push(
          `Row ${rowNum}, column "roll": duplicate roll+exam "${roll}" / "${exam}".`
        );
      } else {
        seenRollExam.add(rollExamKey);
      }
    }

    const marks: [string, number | null, number][] = [];

    for (const col of subjectCols) {
      const rawCell = (row[col.index] ?? "").trim();

      if (rawCell.length === 0) {
        errors.push(
          `Row ${rowNum}, column "${col.header}": cell is blank (use ABS for absent).`
        );
        continue;
      }

      if (rawCell.toUpperCase() === "ABS") {
        marks.push([col.code, null, col.max]);
        continue;
      }

      if (!/^\d+$/.test(rawCell)) {
        errors.push(
          `Row ${rowNum}, column "${col.header}": invalid score "${rawCell}" (must be an integer 0-${col.max} or ABS).`
        );
        continue;
      }

      const score = Number(rawCell);
      if (!Number.isSafeInteger(score) || score < 0 || score > col.max) {
        errors.push(
          `Row ${rowNum}, column "${col.header}": score ${score} is out of range 0-${col.max}.`
        );
        continue;
      }

      marks.push([col.code, score, col.max]);
    }

    students.push({ roll, name, exam, marks });
  }

  if (errors.length > 0) {
    return { students: [], errors };
  }

  return { students, errors: [] };
}
