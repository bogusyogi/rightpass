// The slice of the WebExtension API this extension uses, declared here so the build needs no type package and Chromium's
// `chrome` and Firefox's `browser` (both promise-based in MV3) share one shape. A global script: no imports, no exports.

interface ExtPort {
  postMessage(message: unknown): void;
  onMessage: { addListener(listener: (message: unknown) => void): void };
  onDisconnect: { addListener(listener: () => void): void };
}

interface ExtTab {
  id?: number;
  url?: string;
  status?: string;
}

interface ExtMessageSender {
  id?: string;
  tab?: ExtTab;
  frameId?: number;
  url?: string;
}

interface ExtFrame {
  errorOccurred?: boolean;
  url: string;
  parentFrameId: number;
  documentId?: string;
  documentLifecycle?: string;
}

interface ExtApi {
  runtime: {
    id: string;
    getURL(path: string): string;
    connectNative(name: string): ExtPort;
    sendMessage(message: unknown): Promise<unknown>;
    onMessage: {
      addListener(
        listener: (message: unknown, sender: ExtMessageSender, respond: (reply: unknown) => void) => boolean | undefined,
      ): void;
    };
  };
  tabs: {
    get(tabId: number): Promise<ExtTab>;
    query(query: { active?: boolean; lastFocusedWindow?: boolean; currentWindow?: boolean }): Promise<ExtTab[]>;
    sendMessage(tabId: number, message: unknown, options?: { frameId?: number; documentId?: string }): Promise<unknown>;
    onRemoved: { addListener(listener: (tabId: number) => void): void };
  };
  webNavigation: {
    getFrame(details: { tabId: number; frameId: number }): Promise<ExtFrame | null | undefined>;
    onCommitted: { addListener(listener: (details: { tabId: number; frameId: number; url: string }) => void): void };
  };
  action: {
    setBadgeText(details: { tabId?: number; text: string }): Promise<void>;
  };
  alarms: {
    create(name: string, info: { periodInMinutes: number }): void | Promise<void>;
    onAlarm: { addListener(listener: (alarm: { name: string }) => void): void };
  };
}

declare var chrome: ExtApi;
declare var browser: ExtApi | undefined;
