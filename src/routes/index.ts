import { Router, type Request, type Response } from "express";

const router = Router();

function wantsJson(req: Request): boolean {
  return (
    req.headers.accept?.includes("application/json") === true ||
    req.headers["content-type"]?.includes("application/json") === true
  );
}

function formatUptime(seconds: number): string {
  const h = Math.floor(seconds / 3600);
  const m = Math.floor((seconds % 3600) / 60);
  const s = Math.floor(seconds % 60);
  return `${h}h ${m}m ${s}s`;
}

router.get("/health", (req: Request, res: Response) => {
  const payload = {
    status: "ok",
    timestamp: new Date().toISOString(),
    uptime: process.uptime(),
  };

  if (wantsJson(req)) {
    res.json(payload);
    return;
  }

  res.type("html").send(`<!doctype html>
<html><head><title>Health</title>
<link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.8/dist/css/bootstrap.min.css" rel="stylesheet">
</head><body class="container py-4">
<h1>Service health</h1>
<table class="table table-striped">
<tr><td>status</td><td>OK</td></tr>
<tr><td>timestamp</td><td>${payload.timestamp}</td></tr>
<tr><td>uptime</td><td>${formatUptime(payload.uptime)}</td></tr>
</table>
<a class="btn btn-primary" href="/info">Info</a>
</body></html>`);
});

router.get("/info", (req: Request, res: Response) => {
  const payload = {
    name: "LinuxWeb API",
    version: "1.0.0",
    description: "SSH management API with Socket.IO support",
  };

  if (wantsJson(req)) {
    res.json(payload);
    return;
  }

  res.type("html").send(`<!doctype html>
<html><head><title>Info</title>
<link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.8/dist/css/bootstrap.min.css" rel="stylesheet">
</head><body class="container py-4">
<h1>Info</h1>
<table class="table table-striped">
<tr><td>name</td><td>${payload.name}</td></tr>
<tr><td>version</td><td>${payload.version}</td></tr>
<tr><td>description</td><td>${payload.description}</td></tr>
</table>
<a class="btn btn-primary" href="/health">Health</a>
</body></html>`);
});

router.get("/", (_req, res) => {
  res.redirect("/health");
});

export { router as routes };
