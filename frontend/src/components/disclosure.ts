// Pure helpers for the <Disclosure> primitive (ui.tsx), kept in their own React-free module
// so the id / keyboard logic is unit-testable in the node test env without pulling in React.
//
// `disclosureRegionId` derives the id that a disclosure trigger's aria-controls points at.
// `isActivationKey` is the "does this key activate a control" check (Enter / Space), shared by
// the Disclosure and by the clickable-card rows that can't be a real <button> (they contain
// their own buttons) yet still need keyboard operability.

export function disclosureRegionId(baseId: string): string {
  return `${baseId}-region`;
}

export function isActivationKey(key: string): boolean {
  return key === 'Enter' || key === ' ' || key === 'Spacebar';
}
