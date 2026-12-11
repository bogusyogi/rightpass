import { useState } from "react";
import { Button, Checkbox, DescriptionList, Field, FormStack, Input, Notice, Select } from "@rightkit/react-shell/react";
import { COPY } from "../copy";
import {
  IMPORT_FORMATS,
  migration,
  type FolderMode,
  type ImportFormat,
  type ImportReport,
} from "../lib/migration";
import { useVaultGuard } from "../lib/session";
import type { Collection } from "../lib/vault";

const T = COPY.migration;

/**
 * Migration wizard and sealed portable export (RP-C42..RP-C46).
 * Composes `rightkit-vault-import` via the engine: dry-run reconciliation report first, then explicit commit.
 */
export default function MigrationView({ collections, onImported }: { collections: readonly Collection[]; onImported: () => void }) {
  const guard = useVaultGuard();

  // Standard import state
  const [format, setFormat] = useState<ImportFormat>("nordpass_csv");
  const [path, setPath] = useState("");
  const [collection, setCollection] = useState(collections[0]?.id ?? "");
  const [folderMode, setFolderMode] = useState<FolderMode>("tag");
  const [previewCount, setPreviewCount] = useState<number | undefined>();
  const [report, setReport] = useState<ImportReport | undefined>();
  const [importBusy, setImportBusy] = useState<"preview" | "commit" | undefined>();
  const [importMessage, setImportMessage] = useState("");
  const [importError, setImportError] = useState("");

  // Sealed export state
  const [exportPath, setExportPath] = useState("");
  const [exportPassphrase, setExportPassphrase] = useState("");
  const [overwrite, setOverwrite] = useState(false);
  const [exportBusy, setExportBusy] = useState(false);
  const [exportDone, setExportDone] = useState("");
  const [exportError, setExportError] = useState("");

  // Sealed import state
  const [sealedPath, setSealedPath] = useState("");
  const [sealedPassphrase, setSealedPassphrase] = useState("");
  const [sealedBusy, setSealedBusy] = useState(false);
  const [sealedMessage, setSealedMessage] = useState("");
  const [sealedError, setSealedError] = useState("");

  const runPreview = async () => {
    setImportBusy("preview"); setImportError(""); setImportMessage("");
    const res = await guard(() => migration.preview(format, path.trim()), setImportError);
    setImportBusy(undefined);
    if (res) {
      setPreviewCount(res.item_count);
      setReport(res.report);
      setImportMessage(T.summaryReady(res.item_count));
    }
  };

  const runCommit = async () => {
    setImportBusy("commit"); setImportError(""); setImportMessage("");
    const res = await guard(
      () => migration.commit(format, path.trim(), collection || undefined, folderMode),
      setImportError,
    );
    setImportBusy(undefined);
    if (res) {
      setPreviewCount(undefined);
      setReport(res.report);
      setImportMessage(T.summaryDone(res.imported));
      onImported();
    }
  };

  const runSealedExport = async () => {
    setExportBusy(true); setExportError(""); setExportDone("");
    const res = await guard(
      () => migration.exportSealed(exportPath.trim(), exportPassphrase, overwrite),
      setExportError,
    );
    setExportBusy(false);
    setExportPassphrase("");
    if (res) setExportDone(T.exportDone(res.items, res.bytes));
  };

  const runSealedImport = async (dryRun: boolean) => {
    setSealedBusy(true); setSealedError(""); setSealedMessage("");
    const res = await guard(
      () => migration.importSealed(sealedPath.trim(), sealedPassphrase, { collection: collection || undefined, folderMode, dryRun }),
      setSealedError,
    );
    setSealedBusy(false);
    if (!dryRun) setSealedPassphrase("");
    if (res) {
      setReport(res.report);
      if (dryRun) {
        setPreviewCount(res.item_count);
        setSealedMessage(T.summaryReady(res.item_count));
      } else {
        setPreviewCount(undefined);
        setSealedMessage(T.summaryDone(res.imported ?? 0));
        onImported();
      }
    }
  };

  return (
    <div className="h-full min-h-0 overflow-y-auto p-6" data-testid="migration-view">
      <div className="mx-auto flex max-w-3xl flex-col gap-8">
        <section className="flex flex-col gap-4">
          <div>
            <h1 className="m-0 text-xl font-semibold">{T.importTitle}</h1>
            <p className="rp-muted mt-1 mb-0 text-sm">{T.importBody}</p>
          </div>
          <FormStack>
            <Field label={T.format}>{(f) => (
              <Select<ImportFormat>
                {...f}
                data-testid="import-format"
                label={T.format}
                value={format}
                onChange={(v) => { setFormat(v); setReport(undefined); setPreviewCount(undefined); }}
                options={IMPORT_FORMATS.map((fmt) => ({ value: fmt, label: T.formats[fmt] }))}
              />
            )}</Field>
            <Field label={T.filePath} note={T.filePathNote}>{(f) => (
              <Input {...f} data-testid="import-path" spellCheck={false} value={path} onChange={(e) => setPath(e.target.value)} />
            )}</Field>
            {collections.length > 0 ? (
              <Field label={T.targetVault}>{(f) => (
                <Select
                  {...f}
                  data-testid="import-collection"
                  label={T.targetVault}
                  value={collection}
                  onChange={setCollection}
                  options={collections.map((c) => ({ value: c.id, label: c.name }))}
                />
              )}</Field>
            ) : null}
            <Field label={T.folderMode}>{(f) => (
              <Select<FolderMode>
                {...f}
                data-testid="import-folder-mode"
                label={T.folderMode}
                value={folderMode}
                onChange={setFolderMode}
                options={(["tag", "collection", "ignore"] as const).map((m) => ({ value: m, label: T.folderModes[m] }))}
              />
            )}</Field>
          </FormStack>
          {importError ? <Notice tone="bad" data-testid="import-error">{importError}</Notice> : null}
          {importMessage ? <Notice tone="ok" data-testid="import-message">{importMessage}</Notice> : null}
          <div className="flex gap-2">
            <Button variant="secondary" data-testid="import-preview" disabled={importBusy !== undefined || path.trim() === ""} onClick={() => void runPreview()}>
              {importBusy === "preview" ? T.previewing : T.preview}
            </Button>
            <Button variant="primary" data-testid="import-commit" disabled={importBusy !== undefined || path.trim() === "" || previewCount === undefined} onClick={() => void runCommit()}>
              {importBusy === "commit" ? T.committing : T.commit}
            </Button>
          </div>
          {report ? <ReconciliationReport report={report} /> : null}
        </section>

        <section className="rp-line flex flex-col gap-4 border-t pt-6">
          <div>
            <h2 className="m-0 text-lg font-semibold">{T.sealedExportTitle}</h2>
            <p className="rp-muted mt-1 mb-0 text-sm">{T.sealedExportBody}</p>
          </div>
          <FormStack>
            <Field label={T.exportPath} note={T.exportPathNote}>{(f) => (
              <Input {...f} data-testid="sealed-export-path" spellCheck={false} value={exportPath} onChange={(e) => setExportPath(e.target.value)} />
            )}</Field>
            <Field label={T.passphrase} note={T.passphraseNote}>{(f) => (
              <Input {...f} data-testid="sealed-export-passphrase" type="password" autoComplete="new-password" value={exportPassphrase} onChange={(e) => setExportPassphrase(e.target.value)} />
            )}</Field>
            <Checkbox label={T.overwrite} checked={overwrite} onChange={setOverwrite} />
          </FormStack>
          {exportError ? <Notice tone="bad" data-testid="sealed-export-error">{exportError}</Notice> : null}
          {exportDone ? <Notice tone="ok" data-testid="sealed-export-done">{exportDone}</Notice> : null}
          <div>
            <Button variant="secondary" data-testid="sealed-export-run" disabled={exportBusy || exportPath.trim() === "" || exportPassphrase.length < 12} onClick={() => void runSealedExport()}>
              {exportBusy ? T.exporting : T.runExport}
            </Button>
          </div>
        </section>

        <section className="rp-line flex flex-col gap-4 border-t pt-6">
          <div>
            <h2 className="m-0 text-lg font-semibold">{T.sealedImportTitle}</h2>
            <p className="rp-muted mt-1 mb-0 text-sm">{T.sealedImportBody}</p>
          </div>
          <FormStack>
            <Field label={T.sealedImportPath}>{(f) => (
              <Input {...f} data-testid="sealed-import-path" spellCheck={false} value={sealedPath} onChange={(e) => setSealedPath(e.target.value)} />
            )}</Field>
            <Field label={T.passphrase}>{(f) => (
              <Input {...f} data-testid="sealed-import-passphrase" type="password" autoComplete="current-password" value={sealedPassphrase} onChange={(e) => setSealedPassphrase(e.target.value)} />
            )}</Field>
          </FormStack>
          {sealedError ? <Notice tone="bad" data-testid="sealed-import-error">{sealedError}</Notice> : null}
          {sealedMessage ? <Notice tone="ok" data-testid="sealed-import-message">{sealedMessage}</Notice> : null}
          <div className="flex gap-2">
            <Button variant="secondary" data-testid="sealed-import-preview" disabled={sealedBusy || sealedPath.trim() === "" || sealedPassphrase === ""} onClick={() => void runSealedImport(true)}>
              {T.runSealedPreview}
            </Button>
            <Button variant="primary" data-testid="sealed-import-run" disabled={sealedBusy || sealedPath.trim() === "" || sealedPassphrase === ""} onClick={() => void runSealedImport(false)}>
              {T.runSealedImport}
            </Button>
          </div>
        </section>
      </div>
    </div>
  );
}

function ReconciliationReport({ report }: { report: ImportReport }) {
  const counts = Object.entries(report.counts);
  return (
    <div className="rp-panel flex flex-col gap-3 p-4" data-testid="import-report">
      <Notice tone={report.totals_reconcile ? "ok" : "bad"}>
        {report.totals_reconcile ? T.reconciledOk : T.reconciledWarn}
      </Notice>
      <DescriptionList
        items={[
          ...counts.map(([kind, c]) => ({
            label: kind,
            value: `${c.imported} imported / ${c.rows} rows (merged ${c.merged_duplicates}, rejected ${c.rejected}, re-register ${c.register_again})`,
          })),
          { label: T.rejected, value: String(report.rejected.length) },
          { label: T.unmapped, value: String(report.unmapped.length) },
          { label: T.registerAgain, value: String(report.must_register_again.length) },
          { label: T.flagged, value: String(report.flagged.length) },
          { label: T.duplicates, value: String(report.duplicates.length) },
          { label: T.weakOrReused, value: String(report.password_flags.length) },
        ]}
      />
      {report.must_register_again.length > 0 ? (
        <ul className="rp-muted m-0 list-disc pl-5 text-xs">
          {report.must_register_again.slice(0, 10).map((entry, idx) => (
            <li key={idx}>{entry.item.title || entry.item.record}: {entry.reason}</li>
          ))}
        </ul>
      ) : null}
    </div>
  );
}
