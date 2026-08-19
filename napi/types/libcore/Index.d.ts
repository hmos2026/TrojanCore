/**
 * DSHConnect 原生代理内核（libcore.so）。
 */
export const start: (serverAddr: string, password: string, certPem: string,
  mtu: number, split: number, tunFd: number) => number;
export const stop: () => number;
export const status: () => string;
export const configurePac: (enabled: number, customProxy: string,
  customDirect: string, downloadedPac: string) => number;
export const parsePac: (pacText: string) => string;
export const failedList: () => string;
export const configureUdpRelay: (enabled: number, serverAddr: string,
  token: string) => number;
export const recentDomains: () => string;
export const notifyNetworkChanged: () => number;
