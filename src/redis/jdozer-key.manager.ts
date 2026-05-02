/**
 * JDozerFuzzer Key Manager
 * 
 * Manages the hierarchical key structure for JDozerFuzzer data in Redis.
 * Key format: JDF:{components}:{subcomponents}
 * 
 * Key Types:
 *   Root:      JDF:{FuzzerId}
 *   Operation: JDF:{FuzzerId}:OP:{OperationId}
 *   Fuzzing:   JDF:{FuzzerId}:FZZ:{OperationId}:{CaseId}
 *   Audit:     JDF:{FuzzerId}:AUD:{OperationId}:{CaseId}
 *   Vector:    JDF:VEC:{VectorId}
 */
export class JDozerKeyManager {
  private static readonly PREFIX = 'JDF';

  // --- Key Generators ---

  static getFuzzerKey(fuzzerId: string): string {
    return `${this.PREFIX}:${fuzzerId}`;
  }

  static getOperationKey(fuzzerId: string, operationId: string): string {
    return `${this.PREFIX}:${fuzzerId}:OP:${operationId}`;
  }

  static getFuzzingKey(fuzzerId: string, operationId: string, caseId: string): string {
    return `${this.PREFIX}:${fuzzerId}:FZZ:${operationId}:${caseId}`;
  }

  static getAuditKey(fuzzerId: string, operationId: string, caseId: string): string {
    return `${this.PREFIX}:${fuzzerId}:AUD:${operationId}:${caseId}`;
  }

  static getVectorKey(vectorId: number): string {
    return `${this.PREFIX}:VEC:${vectorId}`;
  }

  // --- Scan Patterns ---

  static getAllFuzzersPattern(): string {
    return `${this.PREFIX}:*`;
  }

  static getOperationsPattern(fuzzerId: string): string {
    return `${this.PREFIX}:${fuzzerId}:OP:*`;
  }

  static getFuzzingPattern(fuzzerId: string, operationId?: string): string {
    if (operationId) {
      return `${this.PREFIX}:${fuzzerId}:FZZ:${operationId}:*`;
    }
    return `${this.PREFIX}:${fuzzerId}:FZZ:*`;
  }

  static getAuditPattern(fuzzerId: string, operationId?: string): string {
    if (operationId) {
      return `${this.PREFIX}:${fuzzerId}:AUD:${operationId}:*`;
    }
    return `${this.PREFIX}:${fuzzerId}:AUD:*`;
  }

  static getVectorsPattern(): string {
    return `${this.PREFIX}:VEC:*`;
  }

  // --- Key Parser ---

  static parseKey(key: string): {
    type: 'ROOT' | 'OPERATION' | 'FUZZING' | 'AUDIT' | 'VECTOR' | 'UNKNOWN';
    fuzzerId?: string;
    operationId?: string;
    caseId?: string;
    vectorId?: number;
  } {
    const parts = key.split(':');

    if (parts[0] !== this.PREFIX) {
      return { type: 'UNKNOWN' };
    }

    // JDF:VEC:{VectorId}
    if (parts.length === 3 && parts[1] === 'VEC') {
      return { type: 'VECTOR', vectorId: parseInt(parts[2]) };
    }

    // JDF:{FuzzerId}
    if (parts.length === 2) {
      return { type: 'ROOT', fuzzerId: parts[1] };
    }

    // JDF:{FuzzerId}:OP:{OperationId}
    if (parts.length === 4 && parts[2] === 'OP') {
      return { type: 'OPERATION', fuzzerId: parts[1], operationId: parts[3] };
    }

    // JDF:{FuzzerId}:FZZ:{OperationId}:{CaseId}
    if (parts.length === 5 && parts[2] === 'FZZ') {
      return { type: 'FUZZING', fuzzerId: parts[1], operationId: parts[3], caseId: parts[4] };
    }

    // JDF:{FuzzerId}:AUD:{OperationId}:{CaseId}
    if (parts.length === 5 && parts[2] === 'AUD') {
      return { type: 'AUDIT', fuzzerId: parts[1], operationId: parts[3], caseId: parts[4] };
    }

    return { type: 'UNKNOWN' };
  }
}
