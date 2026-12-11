// Vault health analysis and opt-in k-anonymity breach checking (`rightkit-vault-health`, RP-C47..RP-C48, RP-C90).
// No password, hash or prefix ever crosses the engine boundary.
import { engineCall } from "./engine";

export type WeakReason =
  | "empty"
  | "too_short"
  | "common"
  | "single_class"
  | "repeats"
  | "sequence"
  | "contains_context";

export interface ItemHealth {
  item_id: string;
  reused_group?: string;
  duplicate_group?: string;
  weak_score: number;
  weak: boolean;
  weak_reasons: WeakReason[];
  breached: boolean | null;
  old: boolean;
  missing_2fa_hint: boolean;
}

export interface HealthSummary {
  items: number;
  reused_items: number;
  reused_groups: number;
  duplicate_items: number;
  duplicate_groups: number;
  weak: number;
  old: number;
  missing_2fa_hint: number;
  breached: number | null;
}

export interface HealthReport {
  items: ItemHealth[];
  summary: HealthSummary;
}

export const health = {
  /** Pure local analysis (zero network calls). */
  report: (oldAfterDays?: number) =>
    engineCall<HealthReport>("vault.health.report", oldAfterDays ? { old_after_days: oldAfterDays } : {}),
  /** Explicit opt-in HIBP 5-character SHA-1 prefix k-anonymity check. */
  breachCheck: (oldAfterDays?: number) =>
    engineCall<HealthReport>("vault.health.breach_check", {
      confirm: true,
      ...(oldAfterDays ? { old_after_days: oldAfterDays } : {}),
    }),
};
