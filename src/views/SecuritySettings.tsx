import { useState } from "react";
import { Button, Field, FormStack, Input, Notice, SectionTitle } from "@rightkit/react-shell/react";
import { COPY } from "../copy";
import { errorText } from "../lib/session";
import { isLocked, vault, type VaultStatus } from "../lib/vault";

const T = COPY.security;

/**
 * Vault security settings (RP-C75): biometric device unlock enrollment/unenrollment and master password change.
 * All policy and key wrapping live in the engine (`rightkit-password-vault`); this view only invokes the engine
 * commands and drops typed password state immediately after submission.
 */
export default function SecuritySettings({
  status,
  onChanged,
  onLocked,
}: {
  status: VaultStatus | undefined;
  onChanged: () => void;
  onLocked: () => void;
}) {
  const [deviceBusy, setDeviceBusy] = useState(false);
  const [deviceNotice, setDeviceNotice] = useState<{ tone: "info" | "bad"; text: string } | undefined>();
  const [newPassword, setNewPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [pwdBusy, setPwdBusy] = useState(false);
  const [pwdNotice, setPwdNotice] = useState<{ tone: "info" | "bad"; text: string } | undefined>();

  const unlocked = status?.unlocked === true;
  const device = status?.device_unlock;
  const mechanism = device?.mechanism?.trim() || "biometrics";

  if (!unlocked) {
    return (
      <div className="flex flex-col gap-3" data-testid="security-settings-locked">
        <Notice tone="info">{T.lockedNote}</Notice>
      </div>
    );
  }

  const toggleDevice = async (enable: boolean) => {
    setDeviceBusy(true);
    setDeviceNotice(undefined);
    try {
      await (enable ? vault.enrollDevice() : vault.unenrollDevice());
      setDeviceNotice({ tone: "info", text: enable ? T.deviceEnabledDone : T.deviceDisabledDone });
      onChanged();
    } catch (e) {
      if (isLocked(e)) { onLocked(); return; }
      setDeviceNotice({ tone: "bad", text: errorText(e) || T.failed });
    } finally {
      setDeviceBusy(false);
    }
  };

  const changePassword = async () => {
    setPwdNotice(undefined);
    if (newPassword !== confirmPassword) {
      setPwdNotice({ tone: "bad", text: T.passwordMismatch });
      return;
    }
    setPwdBusy(true);
    try {
      await vault.changePassword(newPassword);
      setNewPassword("");
      setConfirmPassword("");
      setPwdNotice({ tone: "info", text: T.passwordChanged });
      onChanged();
    } catch (e) {
      if (isLocked(e)) { onLocked(); return; }
      setPwdNotice({ tone: "bad", text: errorText(e) || T.failed });
    } finally {
      setPwdBusy(false);
    }
  };

  const deviceStateText = (): string => {
    switch (device?.state) {
      case "enrolled": return T.deviceEnrolled(mechanism);
      case "available": return T.deviceAvailable(mechanism);
      case "invalidated": return T.deviceInvalidated;
      case "unavailable": return T.deviceUnavailable;
      default: return T.deviceUnsupported;
    }
  };

  return (
    <div className="flex flex-col gap-6" data-testid="security-settings">
      <section className="flex flex-col gap-3" data-testid="security-device-unlock">
        <SectionTitle>{T.deviceTitle}</SectionTitle>
        <p className="rp-muted m-0 text-sm">{T.deviceBody}</p>
        <p className="m-0 text-sm" data-testid="security-device-state">{deviceStateText()}</p>
        {device?.less_protected ? (
          <Notice tone="info" data-testid="security-device-less-protected">{COPY.unlock.deviceLessProtected}</Notice>
        ) : null}
        {deviceNotice ? <Notice tone={deviceNotice.tone} data-testid="security-device-notice">{deviceNotice.text}</Notice> : null}
        <div className="flex gap-2">
          {device?.state === "enrolled" ? (
            <Button variant="secondary" type="button" data-testid="device-unenroll" disabled={deviceBusy} onClick={() => void toggleDevice(false)}>
              {deviceBusy ? T.deviceWorking : T.deviceDisable}
            </Button>
          ) : device?.state === "available" || device?.state === "invalidated" ? (
            <Button variant="primary" type="button" data-testid="device-enroll" disabled={deviceBusy} onClick={() => void toggleDevice(true)}>
              {deviceBusy ? T.deviceWorking : T.deviceEnable}
            </Button>
          ) : null}
        </div>
      </section>

      <form
        className="flex flex-col gap-3"
        data-testid="security-change-password"
        onSubmit={(e) => { e.preventDefault(); void changePassword(); }}
      >
        <SectionTitle>{T.passwordTitle}</SectionTitle>
        <p className="rp-muted m-0 text-sm">{T.passwordBody}</p>
        <FormStack>
          <Field label={T.newPassword}>{(f) => (
            <Input {...f} data-testid="change-password-new" type="password" autoComplete="new-password" value={newPassword} onChange={(e) => setNewPassword(e.target.value)} />
          )}</Field>
          <Field label={T.confirmPassword}>{(f) => (
            <Input {...f} data-testid="change-password-confirm" type="password" autoComplete="new-password" value={confirmPassword} onChange={(e) => setConfirmPassword(e.target.value)} />
          )}</Field>
        </FormStack>
        {pwdNotice ? <Notice tone={pwdNotice.tone} data-testid="change-password-notice">{pwdNotice.text}</Notice> : null}
        <div>
          <Button variant="primary" type="submit" data-testid="change-password-submit" disabled={pwdBusy || newPassword.length === 0 || confirmPassword.length === 0}>
            {pwdBusy ? T.changingPassword : T.changePassword}
          </Button>
        </div>
      </form>
    </div>
  );
}
