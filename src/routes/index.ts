import { Router } from "express";
import fs from "fs";

const router = Router();

router.get("/health", (req, res) => {
  // if content-type is application/json
  if (req.headers["content-type"] === "application/json") {
    res.json({ 
      status: "ok",
      timestamp: new Date().toISOString(),
      uptime: process.uptime(),
    });
  } else {
    // if content-type is text/plain
    // send html content
    const uptime = process.uptime();
    const formattedUptime = `${Math.floor(uptime / 3600)}h ${Math.floor((uptime % 3600) / 60)}m ${Math.floor(uptime % 60)}s`;
    res.send(`<html>\
      <head>\
      <title>Health Check</title>\
       <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.8/dist/css/bootstrap.min.css" rel="stylesheet" integrity="sha384-sRIl4kxILFvY47J16cr9ZwB07vP4J8+LH7qKQnuqkuIAvNWLzeN8tE5YBujZqJLB" crossorigin="anonymous">\
      </head>\
      <body class="container"><h1>Service health</h1>\
      <table class="table table-striped">\
      <tr><td>status</td><td>OK</td></tr>\
      <tr><td>timestamp</td><td>${new Date().toISOString()}</td></tr>\
      <tr><td>uptime</td><td>${formattedUptime}</td></tr>\
      </table>\
      <a href="/info" class="btn btn-primary">Info</a>\
      </body>\
      </html>`);
  }
});

router.get("/info", (req, res) => { 
  // if content-type is application/json
  if (req.headers["content-type"] === "application/json") {
    res.json({
      name: "LinuxWeb API",
      version: "1.0.0",
      description: "SSH management API with Socket.IO support",
    });
  } else {
    // if content-type is text/plain
    // send html content
    res.send(`<html>\
      <head>\
      <title>Info</title>\
       <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.8/dist/css/bootstrap.min.css" rel="stylesheet" integrity="sha384-sRIl4kxILFvY47J16cr9ZwB07vP4J8+LH7qKQnuqkuIAvNWLzeN8tE5YBujZqJLB" crossorigin="anonymous">\
      </head>\
      <body class="container"><h1>Info</h1>\
      <table class="table table-striped">\
      <tr><td>name</td><td>LinuxWeb API</td></tr>\
      <tr><td>version</td><td>1.0.0</td></tr>\
      <tr><td>description</td><td>SSH management API with Socket.IO support</td></tr>\
      </table>\
      <a href="/health" class="btn btn-primary">Health</a>\
      <a href="/log" class="btn btn-primary">Log</a>\
      </body>\
      </html>`);
  }
});
router.get("/log", (req, res) => {
  // if content-type is application/json
  if (req.headers["content-type"] === "application/json") {
    res.json({
      logs: "Logs are not available in this version",
    });
  } else {
    // if content-type is text/plain
    // send html content
    const infoText = fs
      .readFileSync("storage/logs/info.log", "utf8")
      .replace(/\n/g, "")
      .replace(/\r/g, "")
      .split("}")
      .filter((line) => line.trim() !== "");
    const errorText = fs
      .readFileSync("storage/logs/error.log", "utf8")
      .replace(/\n/g, "")
      .replace(/\r/g, "")
      .split("}")
      .filter((line) => line.trim() !== "");
    const warningText = fs
      .readFileSync("storage/logs/warn.log", "utf8")
      .replace(/\n/g, "")
      .replace(/\r/g, "")
      .split("}")
      .filter((line) => line.trim() !== "");
      const x = {  message: 'Health check requested',  level: 'info',  timestamp: '2026-03-24T03:02:13.235Z'}
    res.send(`<html>\
      <head>\
      <title>Logs</title>\
       <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.8/dist/css/bootstrap.min.css" rel="stylesheet" integrity="sha384-sRIl4kxILFvY47J16cr9ZwB07vP4J8+LH7qKQnuqkuIAvNWLzeN8tE5YBujZqJLB" crossorigin="anonymous">\
      </head>\
      <body class="container"><h1>Logs</h1>\
      <table class="table table-striped">\
      ${infoText
        .map((line) => { 
          return `<tr><td>${line}}</td></tr>`;
        })
        .join("")}\
        <tr><td><h2>Error</h2></td></tr>\
        ${errorText
          .map((line) => {
            return `<tr><td>${line}}</td></tr>`;
          })
          .join("")}\
        <tr><td><h2>Warning</h2></td></tr>\
        ${warningText
          .map((line) => {
            return `<tr><td>${line}}</td></tr>`;
          })
          .join("")}\
      </table>\
      <a href="/health" class="btn btn-primary">Health</a>\
      <a href="/info" class="btn btn-primary">Info</a>\
      </body>\
      </html>`);
  }
});
router.get("/", (_req, res) => {
  res.redirect("/health");
});

export { router as routes };


