import { Injectable } from '@nestjs/common';
import { Tool } from '@rekog/mcp-nest';
import type { Context } from '@rekog/mcp-nest';
import { z } from 'zod';
import { RedisService } from '../redis/redis.service';

/**
 * MCP Tools for accessing the JDozerFuzzer attack vector library (VEC).
 * Attack vectors are global resources (not tied to a specific fuzzer instance).
 * Each vector contains the payload, category, severity, CWE/OWASP references,
 * and mitigation guidance.
 */
@Injectable()
export class VectorTool {
  constructor(private readonly redis: RedisService) {}

  @Tool({
    name: 'get_attack_vectors',
    description:
      'Fetch a paginated list of attack vectors from the JDozerFuzzer vector library. ' +
      'Vectors are global (not tied to a specific fuzzer) and contain: ' +
      'id, description, type (XSS/SQLi/DoS/XXE/etc.), subcategory, context, ' +
      'severity, CWE, OWASP category, technique, tags, and mitigation guidance.',
    parameters: z.object({
      limit: z.number().min(1).max(100).default(20).describe('Number of vectors to fetch'),
      offset: z.number().min(0).default(0).describe('Pagination offset'),
    }),
  })
  async getAttackVectors(
    { limit, offset }: { limit: number; offset: number },
    _context: Context,
  ) {
    const result = await this.redis.getAttackVectors(limit, offset);
    return {
      content: [
        {
          type: 'text' as const,
          text: JSON.stringify(
            {
              pagination: { limit, offset, total: result.total },
              vectors: result.records,
            },
            null,
            2,
          ),
        },
      ],
    };
  }

  @Tool({
    name: 'get_attack_vector_detail',
    description:
      'Get the complete detail of a specific attack vector by its numeric ID. ' +
      'Contains: description, base64-encoded script/payload, type, owasp_category, ' +
      'subcategory, context, tags, technique, browser_specific, severity, ' +
      'cwe_id, mitigation steps, detection_score, and impact_score.',
    parameters: z.object({
      vectorId: z.number().int().min(1).describe('Numeric ID of the attack vector (e.g., 1, 12, 100, 495)'),
    }),
  })
  async getAttackVectorDetail(
    { vectorId }: { vectorId: number },
    _context: Context,
  ) {
    const data = await this.redis.getAttackVector(vectorId);
    return {
      content: [
        {
          type: 'text' as const,
          text: data
            ? JSON.stringify(data, null, 2)
            : `Attack vector ${vectorId} not found.`,
        },
      ],
    };
  }
}
