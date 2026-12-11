// Vault import and sealed export via the engine (`rightkit-vault-import`, RP-C42..RP-C46).
// Preview returns only the secret-free ImportReport; parsing and KDF run inside the Rust engine.
import { engineCall } from "./engine";

export type ImportFormat =
  | "nordpass_csv"
  | "1password_csv"
  | "1password_1pux"
  | "bitwarden_csv"
  | "bitwarden_json"
  | "keepass_xml"
  | "fido_cxf_json";

export type FolderMode = "tag" | "collection" | "ignore";

export interface SourceRef {
  record: string;
  title: string;
}

export interface TypeCount {
  rows: number;
  imported: number;
  rejected: number;
  merged_duplicates: number;
  register_again: number;
}

export interface ImportReport {
  format: string;
  counts: Record<string, TypeCount>;
  totals_reconcile: boolean;
  rejected: { item: SourceRef; reason: string }[];
  unmapped: { item: SourceRef; fields: string[] }[];
  must_register_again: { item: SourceRef; rp_id: string | null; reason: string }[];
  flagged: { item: SourceRef; flags: string[] }[];
  duplicates: { kind: string; origin: string | null; username: string | null; items: SourceRef[] }[];
  passwords_checked: number;
  password_flags: { item: SourceRef; weak: boolean; reused: boolean }[];
  folders: Record<string, number>;
  notes: string[];
}

export interface ImportPreviewResult {
  format: string;
  item_count: number;
  report: ImportReport;
}

export interface ImportCommitResult {
  format: string;
  imported: number;
  collection: string;
  report: ImportReport;
}

export interface SealedExportResult {
  path: string;
  bytes: number;
  items: number;
  format: string;
}

export const IMPORT_FORMATS: readonly ImportFormat[] = [
  "nordpass_csv",
  "1password_csv",
  "1password_1pux",
  "bitwarden_csv",
  "bitwarden_json",
  "keepass_xml",
  "fido_cxf_json",
];

export const migration = {
  preview: (format: ImportFormat, path: string) =>
    engineCall<ImportPreviewResult>("vault.import.preview", { format, path }),
  commit: (format: ImportFormat, path: string, collection?: string, folderMode: FolderMode = "tag") =>
    engineCall<ImportCommitResult>("vault.import.commit", {
      format,
      path,
      folder_mode: folderMode,
      ...(collection ? { collection } : {}),
    }),
  exportSealed: (path: string, passphrase: string, overwrite = false) =>
    engineCall<SealedExportResult>("vault.export.sealed", { path, passphrase, overwrite }),
  importSealed: (path: string, passphrase: string, opts: { collection?: string; folderMode?: FolderMode; dryRun?: boolean } = {}) =>
    engineCall<ImportPreviewResult & { imported?: number }>("vault.import.sealed", {
      path,
      passphrase,
      folder_mode: opts.folderMode ?? "tag",
      dry_run: opts.dryRun === true,
      ...(opts.collection ? { collection: opts.collection } : {}),
    }),
};
