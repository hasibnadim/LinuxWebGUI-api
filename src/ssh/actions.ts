import { Socket } from 'socket.io';
import { SSHClient } from './client';

export interface CommandResult {
  stdout: string;
  stderr: string;
  exitCode: number;
}

export async function executeCommand(client: SSHClient, command: string): Promise<CommandResult> {
  return await client.executeCommand(command);
}

export async function executeMultipleCommands(client: SSHClient, commands: string[]): Promise<CommandResult[]> {
  const results: CommandResult[] = [];
  
  for (const command of commands) {
    try {
      const result = await client.executeCommand(command);
      results.push(result);
    } catch (error) {
      results.push({
        stdout: '',
        stderr: error instanceof Error ? error.message : String(error),
        exitCode: -1
      });
    }
  }
  
  return results;
}
 