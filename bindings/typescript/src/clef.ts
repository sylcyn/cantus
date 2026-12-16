/** Clef deployment mode constants shared across TypeScript applications. */
export const ClefMode = {
  Embedded: "embedded",
  LocalBroker: "local_broker",
  NetworkNode: "network_node",
} as const;

export type ClefModeValue = (typeof ClefMode)[keyof typeof ClefMode];
