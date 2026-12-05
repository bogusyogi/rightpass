// Wording. Desktop strings are shared from the desktop copy file (a plain object with no imports); the few strings that
// exist only on the web are added here. No view hard-codes a product string.
import { COPY as DESKTOP } from "@desktop/copy";

export const COPY = {
  ...DESKTOP,
  web: {
    enrollTitle: "Create your vault in this browser",
    enrollBody: "Your master password and a Secret Key are made here, in this browser. Neither is sent to a server.",
    recoverHint: "Already have a vault? Pairing from a trusted device and recovery arrive with device enrollment.",
    noVaultTitle: "No vault in this browser",
    sessionNote: "This is a temporary session. Locking clears keys and decrypted data from this tab.",
    unsupported: "This browser cannot run the vault. Use a current Chrome, Edge, Firefox or Safari, or the native app.",
    kdfUnsupported: "This browser cannot allocate the memory this vault needs to unlock. Use another browser or device.",
    memory: "The browser ran out of memory for the vault. Close other tabs and try again.",
    storageBlocked: "Browser storage is unavailable (private mode or blocked). RightPass cannot keep a vault here.",
    lockedIdle: "Locked after 5 minutes without activity.",
    sync: "Sync", syncNotConfigured: "Sync is not set up yet", syncOff: "Changes are kept in this browser only.",
    devicesTitle: "Devices", devicesBody: "Enrolled devices, pairing and revocation will be managed here once device enrollment is available.",
    thisBrowser: "This browser", accountId: "Account",
    search: "Search titles, user names and websites", results: "Results", newItem: "New item", noSelection: "Select an item or create one.",
    showing: (n: number) => (n === 1 ? "1 item" : `${n} items`),
    copyFailed: "The browser did not allow copying.",
    saveItem: "Save item", saved: "Saved.",
    deleteConfirm: "Delete", errorGeneric: "That did not work. Try again.",
  },
} as const;
