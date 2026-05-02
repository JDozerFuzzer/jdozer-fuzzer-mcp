import { Module } from '@nestjs/common';
import { AppController } from './app.controller';
import { AppService } from './app.service';
import { RedisModule } from './redis/redis.module';
import { McpModule, McpTransportType } from '@rekog/mcp-nest';
import { FuzzerTool } from './tools/fuzzer.tool';
import { FuzzingTool } from './tools/fuzzing.tool';
import { AuditTool } from './tools/audit.tool';
import { VectorTool } from './tools/vector.tool';

@Module({
  imports: [
    RedisModule,
    McpModule.forRoot({
      name: 'mcp-jdozerfuzzer',
      version: '1.0.0',
      transport: [
        McpTransportType.STREAMABLE_HTTP,
      ],
      sseEndpoint: '/sse',
      messagesEndpoint: '/messages',
      mcpEndpoint: '/mcp',
    }),
  ],
  controllers: [AppController],
  providers: [AppService, FuzzerTool, FuzzingTool, AuditTool, VectorTool],
})
export class AppModule {}
