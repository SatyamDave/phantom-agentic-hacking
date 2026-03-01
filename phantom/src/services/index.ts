// YC Hackathon "Phantom" - Built by Udaya, Satyam, Varun

/**
 * Services Module
 *
 * Exports DI container and service classes for Phantom agent execution.
 * Services are pure domain logic with no Temporal dependencies.
 */

export { Container, getOrCreateContainer, removeContainer } from './container.js';
export type { ContainerDependencies } from './container.js';

export { ConfigLoaderService } from './config-loader.js';
export { ExploitationCheckerService } from './exploitation-checker.js';
export { AgentExecutionService } from './agent-execution.js';
export type { AgentExecutionInput } from './agent-execution.js';

export { assembleFinalReport, injectModelIntoReport } from './reporting.js';
export { loadPrompt } from './prompt-manager.js';
