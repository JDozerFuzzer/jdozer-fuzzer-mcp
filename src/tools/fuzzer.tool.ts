import { Injectable } from '@nestjs/common';
import { Tool } from '@rekog/mcp-nest';
import type { Context } from '@rekog/mcp-nest';
import { z } from 'zod';
import { RedisService } from '../redis/redis.service';

/**
 * MCP Tools for navigating JDozerFuzzer instances and operations.
 * These tools allow the LLM to discover available fuzzers, list their operations,
 * and get summary statistics before diving into specific records.
 */
@Injectable()
export class FuzzerTool {
  constructor(private readonly redis: RedisService) {}

  @Tool({
    name: 'list_fuzzer_instances',
    description:
      'List all JDozerFuzzer instances available in the database. ' +
      'Returns the Redis keys for each fuzzer root entry. ' +
      'Use this as the first step to discover which fuzzer runs are available for analysis.',
    parameters: z.object({}),
  })
  async listFuzzerInstances(_params: Record<string, never>, _context: Context) {
    const keys = await this.redis.listFuzzerInstances();
    return {
      content: [
        {
          type: 'text' as const,
          text: JSON.stringify(
            {
              total: keys.length,
              instances: keys,
            },
            null,
            2,
          ),
        },
      ],
    };
  }

  @Tool({
    name: 'get_fuzzer_details',
    description:
      'Get the details and metadata of a specific fuzzer instance including its configuration, ' +
      'execution state, and global statistics.',
    parameters: z.object({
      fuzzerId: z.string().uuid().describe('UUID of the fuzzer instance'),
    }),
  })
  async getFuzzerDetails({ fuzzerId }: { fuzzerId: string }, _context: Context) {
    const data = await this.redis.getFuzzerInstance(fuzzerId);
    return {
      content: [
        {
          type: 'text' as const,
          text: data
            ? JSON.stringify(data, null, 2)
            : `Fuzzer instance ${fuzzerId} not found.`,
        },
      ],
    };
  }

  @Tool({
    name: 'get_fuzzer_summary',
    description:
      'Get a statistical summary for a fuzzer instance: total number of operations, ' +
      'fuzzing records (FZZ), and audit records (AUD). ' +
      'Useful to understand the scope of a test run before diving into specifics.',
    parameters: z.object({
      fuzzerId: z.string().uuid().describe('UUID of the fuzzer instance'),
    }),
  })
  async getFuzzerSummary({ fuzzerId }: { fuzzerId: string }, _context: Context) {
    const [stats, instanceData] = await Promise.all([
      this.redis.getFuzzerStats(fuzzerId),
      this.redis.getFuzzerInstance(fuzzerId),
    ]);
    return {
      content: [
        {
          type: 'text' as const,
          text: JSON.stringify(
            {
              fuzzerId,
              instance: instanceData,
              stats,
            },
            null,
            2,
          ),
        },
      ],
    };
  }

  @Tool({
    name: 'list_operations',
    description:
      'List all OpenAPI operations tested by a specific fuzzer instance. ' +
      'Each operation corresponds to an API endpoint (e.g., addPet, deletePet). ' +
      'Returns operation keys and their data (HTTP method, path, schema).',
    parameters: z.object({
      fuzzerId: z.string().uuid().describe('UUID of the fuzzer instance'),
    }),
  })
  async listOperations({ fuzzerId }: { fuzzerId: string }, _context: Context) {
    const keys = await this.redis.listOperations(fuzzerId);
    const records = await this.redis.getRecordsBatch(keys);
    return {
      content: [
        {
          type: 'text' as const,
          text: JSON.stringify(
            {
              fuzzerId,
              total: records.length,
              operations: records.map((r) => ({
                key: r.key,
                operationId: r.key.split(':').pop(),
                data: r.data,
              })),
            },
            null,
            2,
          ),
        },
      ],
    };
  }

  @Tool({
    name: 'get_operation_details',
    description:
      'Get detailed information about a specific OpenAPI operation including its schema, ' +
      'HTTP method, path, required parameters, and per-operation statistics.',
    parameters: z.object({
      fuzzerId: z.string().uuid().describe('UUID of the fuzzer instance'),
      operationId: z.string().min(1).describe('OpenAPI operation identifier (e.g., addPet, deletePet)'),
    }),
  })
  async getOperationDetails(
    { fuzzerId, operationId }: { fuzzerId: string; operationId: string },
    _context: Context,
  ) {
    const data = await this.redis.getOperation(fuzzerId, operationId);
    return {
      content: [
        {
          type: 'text' as const,
          text: data
            ? JSON.stringify(data, null, 2)
            : `Operation ${operationId} not found for fuzzer ${fuzzerId}.`,
        },
      ],
    };
  }
}
