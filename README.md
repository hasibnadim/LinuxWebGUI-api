# LinuxWeb API

SSH management API with Socket.IO support for LinuxWebGUI.

## Project Structure

```
src/
├── index.ts             ← app entry point
├── server.ts            ← http + socket.io server setup
├── socket/
│   ├── index.ts         ← registers all socket namespaces/handlers
│   └── handlers.ts      ← individual socket event logic
├── ssh/
│   ├── client.ts        ← ssh2 connection wrapper
│   └── actions.ts       ← named SSH actions (exec commands etc.)
├── routes/
│   └── index.ts         ← any REST endpoints (health check, etc.)
├── middleware/
│   └── cors.ts          ← cors + auth middleware
└── config.ts            ← loads .env values
```

## Installation

```bash
npm install
```

## Configuration

Create a `.env` file based on `.env.example`:

```env
PORT=3000
CORS_ORIGIN=http://localhost:3001
SSH_HOST=localhost
SSH_PORT=22
SSH_USERNAME=
SSH_PASSWORD=
SSH_PRIVATE_KEY=
SSH_PRIVATE_KEY_PASSPHRASE=
```

## Development

```bash
npm run dev
```

## Build

```bash
npm run build
```

## Production

```bash
npm start
```

## Socket.IO Events

### SSH Connection Events

- `ssh:connect` - Connect to SSH server
- `ssh:execute` - Execute command on connected SSH server
- `ssh:disconnect` - Disconnect from SSH server

### Response Events

- `ssh:connected` - Connection successful
- `ssh:output` - Command execution result
- `ssh:disconnected` - Disconnection successful
- `ssh:error` - Error occurred

## REST Endpoints

- `GET /api/health` - Health check
- `GET /api/info` - API information
