import { Injectable } from '@nestjs/common';
import { Tool } from '@rekog/mcp-nest';
import type { Context } from '@rekog/mcp-nest';
import { z } from 'zod';
import { RedisService } from '../redis/redis.service';

/**
 * MCP Tools for accessing JDozerFuzzer fuzzing test records (FZZ).
 * Each FZZ record contains the full request/response data, mutations applied,
 * timings, and OpenAPI contract validation for a single test case.
 */
@Injectable()
export class FuzzingTool {
  constructor(private readonly redis: RedisService) {}

  @Tool({
    name: 'get_fuzzing_records',
    description:
      'Fetch a paginated list of fuzzing test records (FZZ) for a fuzzer instance. ' +
      'Each record contains the HTTP request, response, mutations, and audit data. ' +
      'Optionally filter by operationId. A typical test run generates ~15,000 records, ' +
      'so always use pagination (limit/offset) to avoid overwhelming the context.',
    parameters: z.object({
      fuzzerId: z.string().uuid().describe('UUID of the fuzzer instance'),
      operationId: z.string().optional().describe('Filter by OpenAPI operation (e.g., addPet). Omit to get all operations.'),
      limit: z.number().min(1).max(100).default(20).describe('Number of records to fetch (max 100)'),
      offset: z.number().min(0).default(0).describe('Pagination offset'),
    }),
  })
  async getFuzzingRecords(
    { fuzzerId, operationId, limit, offset }: { fuzzerId: string; operationId?: string; limit: number; offset: number },
    _context: Context,
  ) {
    const result = await this.redis.getFuzzingRecords(fuzzerId, operationId, limit, offset);
    return {
      content: [
        {
          type: 'text' as const,
          text: JSON.stringify(
            {
              fuzzerId,
              operationId: operationId || 'all',
              pagination: { limit, offset, total: result.total },
              records: result.records,
            },
            null,
            2,
          ),
        },
      ],
    };
  }

  @Tool({
    name: 'get_fuzzing_record_detail',
    description:
      'Get the complete detail of a single fuzzing test record (FZZ) including: ' +
      '- Full HTTP request (method, URL, headers, body, payload) ' +
      '- Full HTTP response (statusCode, statusMessage, headers, payload, timings) ' +
      '- Mutations applied (payload and/or path modifications with vectorId) ' +
      '- OpenAPI audit results (statusCode validation, payload schema validation)',
    parameters: z.object({
      fuzzerId: z.string().uuid().describe('UUID of the fuzzer instance'),
      operationId: z.string().min(1).describe('OpenAPI operation identifier'),
      caseId: z.string().uuid().describe('UUID of the test case'),
    }),
  })
  async getFuzzingRecordDetail(
    { fuzzerId, operationId, caseId }: { fuzzerId: string; operationId: string; caseId: string },
    _context: Context,
  ) {
    const data = await this.redis.getFuzzingRecord(fuzzerId, operationId, caseId);
    return {
      content: [
        {
          type: 'text' as const,
          text: data
            ? JSON.stringify(data, null, 2)
            : `FZZ record not found: fuzzerId=${fuzzerId}, operationId=${operationId}, caseId=${caseId}`,
        },
      ],
    };
  }

  @Tool({
    name: 'get_fuzzing_records_by_status_code',
    description:
      'Filter fuzzing records (FZZ) by HTTP response status code. ' +
      'Useful for finding all requests that returned a specific status (e.g., 500 for server errors, ' +
      '401 for auth issues, 200 for successful requests that should have been rejected).',
    parameters: z.object({
      fuzzerId: z.string().uuid().describe('UUID of the fuzzer instance'),
      statusCode: z.number().min(100).max(599).describe('HTTP status code to filter by (e.g., 200, 400, 500)'),
      operationId: z.string().optional().describe('Optional: filter by specific operation'),
      limit: z.number().min(1).max(100).default(20).describe('Maximum number of results'),
    }),
  })
  async getFuzzingRecordsByStatusCode(
    { fuzzerId, statusCode, operationId, limit }: { fuzzerId: string; statusCode: number; operationId?: string; limit: number },
    _context: Context,
  ) {
    const records = await this.redis.getFuzzingRecordsByStatusCode(fuzzerId, statusCode, operationId, limit);
    return {
      content: [
        {
          type: 'text' as const,
          text: JSON.stringify(
            {
              fuzzerId,
              filter: { statusCode, operationId: operationId || 'all' },
              total: records.length,
              records,
            },
            null,
            2,
          ),
        },
      ],
    };
  }

  @Tool({
    name: 'list_fuzzing_keys',
    description:
      'List only the Redis keys (without fetching data) of fuzzing records for a fuzzer. ' +
      'Useful for understanding the volume and distribution of test cases ' +
      'before fetching the actual data. Returns key names which contain operationId and caseId.',
    parameters: z.object({
      fuzzerId: z.string().uuid().describe('UUID of the fuzzer instance'),
      operationId: z.string().optional().describe('Filter by operation'),
      limit: z.number().min(1).max(500).default(100).describe('Maximum number of keys to return'),
      offset: z.number().min(0).default(0).describe('Pagination offset'),
    }),
  })
  async listFuzzingKeys(
    { fuzzerId, operationId, limit, offset }: { fuzzerId: string; operationId?: string; limit: number; offset: number },
    _context: Context,
  ) {
    const pattern = operationId
      ? `JDF:${fuzzerId}:FZZ:${operationId}:*`
      : `JDF:${fuzzerId}:FZZ:*`;
    const { keys, total } = await this.redis.scanKeysPaginated(pattern, limit, offset);
    return {
      content: [
        {
          type: 'text' as const,
          text: JSON.stringify(
            {
              fuzzerId,
              operationId: operationId || 'all',
              pagination: { limit, offset, total },
              keys,
            },
            null,
            2,
          ),
        },
      ],
    };
  }
}
