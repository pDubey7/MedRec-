/** Shapes returned by GET/POST /api/demo/access-probe. */

export type PurposeOption = "TREATMENT" | "RESEARCH" | "PATIENT_ACCESS";

export interface Relationship {
  type: string;
  active: boolean;
}

export interface Persona {
  id: "doctor" | "labtech" | "patient";
  email: string;
  role: string;
  mfaEnabled: boolean;
  relationship: Relationship;
  label: string;
  caption: string;
  expectation: string;
}

export interface ProbeCatalog {
  patient: {
    id: string;
    mrn: string;
    givenName: string;
    familyName: string;
  };
  personas: Persona[];
  purposes: PurposeOption[];
}

export interface ProbeResult {
  input: {
    persona: string;
    email: string;
    role: string;
    purpose: PurposeOption | null;
    patientId: string;
    relationship: Relationship;
  };
  http: {
    status: number;
    allowed: boolean;
    durationMs: number;
    body: unknown;
  };
  decision: {
    decision: "ALLOW" | "DENY";
    policy: string;
    reason: string;
  };
  corroborated: boolean;
}
