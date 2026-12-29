import serverless from "serverless-http";
import { app } from "./index";
import { initDb } from "./database";

const api = serverless(app);
let ready: Promise<void> | undefined;
export async function handler(event: object, context: object) {
  if (!ready) {
    ready = initDb().catch(error => {
      ready = undefined;
      throw error;
    });
  }
  await ready;
  return api(event, context);
}
