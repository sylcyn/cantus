/** Global soft-delete filter values aligned with cantus-core::RecordFilter. */
export const RecordFilter = {
  Active: "active",
  Trashed: "trashed",
  All: "all",
} as const;

export type RecordFilterValue = (typeof RecordFilter)[keyof typeof RecordFilter];

/** Dual-channel sync framing identifiers aligned with cantus-cadence::SyncChannel. */
export const SyncChannel = {
  DurableOps: 0x01,
  EphemeralPresence: 0x02,
} as const;
