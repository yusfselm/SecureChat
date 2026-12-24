/**
 * Owner: A
 * Builds the Fastify app without starting it, so tests and experiments can use app.inject().
 */
import fastifyCookie from "@fastify/cookie";
import fastifyRateLimit from "@fastify/rate-limit";
import fastifyWebsocket from "@fastify/websocket";
import Fastify from "fastify";
import { registerAuthRoutes } from "./auth/routes.ts";
import { closeDatabase } from "./db/index.ts";
import { registerConversationRoutes } from "./routes/conversations.ts";
import { registerUserRoutes } from "./routes/users.ts";
import { registerRelayRoutes } from "./ws/relay.ts";

export function buildApp() {
  // Logger stays off by default: request bodies may contain passwords. If you enable it,
  // never log bodies, cookies or message payloads (PDF §4, experiment 06).
  const app = Fastify({ logger: false });

  app.register(fastifyCookie);
  app.register(fastifyRateLimit, { global: false });
  app.register(fastifyWebsocket);

  app.get("/api/health", async () => ({ ok: true }));

  app.register(registerAuthRoutes);
  app.register(registerUserRoutes);
  app.register(registerConversationRoutes);
  app.register(registerRelayRoutes);

  app.addHook("onClose", async () => {
    closeDatabase();
  });

  return app;
}
