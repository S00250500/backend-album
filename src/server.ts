import { app } from './index';
import { initDb, closeDb } from './database';
import dotenv from 'dotenv';

dotenv.config();

const PORT = Number(process.env.PORT) || 3001;

async function start() {
    await initDb();
    const host = process.env.HOST || (process.env.RENDER ? '0.0.0.0' : '127.0.0.1');
    const server = app.listen(PORT, host, (error) => {
        if (error) {
            console.error("Error starting server");
            process.exit(1);
        } else {
            console.log("Server is running on port", PORT);
        }
    });
    const stop = () => server.close(() => void closeDb());
    process.once('SIGINT', stop);
    process.once('SIGTERM', stop);
}
start().catch(async () => {
    console.error("Database startup failed");
    await closeDb();
    process.exitCode = 1;
});
