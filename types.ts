export enum UserRole {
  ADMIN = 'ADMIN',
  TEACHER = 'TEACHER',
  PARENT = 'PARENT',
  STUDENT = 'STUDENT'
}

export interface User {
  id: string;
  name: string;
  email: string;
  role: UserRole;
  avatar?: string;
  tscNumber?: string;
  nemisId?: string;
  createdAt?: string;
}

export interface AuthStatus {
  adminConfigured: boolean;
  envPasscodeConfigured: boolean;
  canClaimAdmin: boolean;
}

export interface Student {
  id: string;
  name: string;
  nemisUpi: string;
  grade: string;
  stream: string;
  cbcProgress: number; // 0-100
  feeBalance: number;
  lastAssessment: string;
}

export interface FeeTransaction {
  id: string;
  date: string;
  amount: number;
  method: 'M-Pesa' | 'Bank Transfer' | 'Cash';
  receiptNumber: string;
  status: 'Completed' | 'Pending' | 'Failed';
}

export interface FinanceCollection {
  id: string;
  name: string;
  category: 'Term Games' | 'Registration' | 'BOG Collection' | 'Rubric Assessment';
  amount: number;
  ref: string;
  date: string;
  status: 'Reconciled' | 'Pending';
}

export interface AuditLogEntry {
  id: string;
  timestamp: string;
  actorEmail: string;
  actorRole: string;
  action: string;
  status: 'SUCCESS' | 'DENIED' | 'ERROR';
  detail: string;
}

export interface RubricCriterion {
  task: string;
  EE: string;
  ME: string;
  AE: string;
  BE: string;
}

export interface CbcRubric {
  learningArea: string;
  grade: string;
  criteria: RubricCriterion[];
}

export interface Book {
  id: string;
  title: string;
  author: string;
  category: string;
  isbn: string;
  copiesAvailable: number;
}
