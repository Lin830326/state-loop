import { resolve } from 'node:path';
import {
  LiveSampleStore,
  NarrativeReportAdapter,
  RecipeRegistry,
  ReconciliationJsonAdapter,
  StateLoopEngine,
} from '../../src/index.ts';
import type { ActorContext } from '../../src/index.ts';
import { createReviewConsoleServer } from './console.ts';

async function main(): Promise<void> {
  const dataDir = resolve('.state-loop-tmp/console-data');
  const engine = new StateLoopEngine({
    workspaceDir: resolve(dataDir, 'sandboxes'),
    dbPath: resolve(dataDir, 'state-loop.sqlite'),
    sampleStore: new LiveSampleStore(resolve(dataDir, 'samples')),
    recipeRegistry: new RecipeRegistry(resolve(dataDir, 'recipes')),
  });

  const actors: Record<string, ActorContext> = {
    editor: {
      userId: 'wuhe-editor',
      tenantId: 'tenant-alpha',
      roles: ['editor'],
      permissions: [
        'snapshot:read',
        'state:commit',
        'state:rollback',
        'sample:promote',
        'recipe:promote',
      ],
      rlsScope: { department: 'construction', entityId: 'TW-HQ' },
    },
    approver: {
      userId: 'cfo-approver',
      principalKind: 'human',
      tenantId: 'tenant-alpha',
      roles: ['approver'],
      permissions: [
        'snapshot:read',
        'state:approve',
        'state:commit',
        'state:rollback',
        'sample:promote',
        'recipe:promote',
      ],
      rlsScope: { department: 'construction', entityId: 'TW-HQ' },
    },
    viewer: {
      userId: 'auditor-viewer',
      tenantId: 'tenant-alpha',
      roles: ['viewer'],
      permissions: ['snapshot:read'],
      rlsScope: { department: 'construction', entityId: 'TW-HQ' },
    },
  };

  const port = Number(process.env.PORT ?? 4173);
  const consoleServer = createReviewConsoleServer({
    engine,
    adapters: [new NarrativeReportAdapter(), new ReconciliationJsonAdapter()],
    actors,
    defaultActorId: 'editor',
    port,
  });

  await consoleServer.start();
  console.log(`State-Loop optional dev console started: ${consoleServer.url}`);
  console.log(`SQLite persistence path: ${resolve(dataDir, 'state-loop.sqlite')}`);
  console.log('Press Ctrl+C to stop the server.');

  const shutdown = async (): Promise<void> => {
    await consoleServer.stop();
    await engine.close();
    process.exit(0);
  };

  process.once('SIGINT', () => void shutdown());
  process.once('SIGTERM', () => void shutdown());
}

await main();
