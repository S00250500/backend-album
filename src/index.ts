import 'dotenv/config';
import express, { Application, Request, Response, NextFunction } from "express";
import helmet from "helmet";
import { rateLimit } from "express-rate-limit";
import albumRoutes from './routes/albums';
import authRoutes from './routes/auth';
import userRoutes, { register } from './routes/users';
import dotenv from "dotenv";
import cors from 'cors';
import lastfmRoutes from './routes/lastfm';

dotenv.config();

const PORT = Number(process.env.PORT) || 3001;

const app: Application = express();
const origin = process.env.FRONTEND_ORIGIN || "http://localhost:4200";
if (new URL(origin).origin !== origin) throw new Error("Provide an exact frontend origin");
if (process.env.TRUST_PROXY_HOPS === '1') app.set('trust proxy', 1);

app.use(helmet());
app.use((req, res, next) => {
  res.set('Cache-Control', 'no-store');
  const area = req.path.split('/')[3];
  const knownArea = ['users', 'login', 'auth', 'register', 'albums', 'lastfm'].includes(area)
    ? area : 'other';
  res.on('finish', () => {
    const id = res.locals.target || req.params?.id;
    const target = typeof id === 'string' && /^[a-f0-9]{24}$/i.test(id) ? id : undefined;
    console.info(JSON.stringify({
      time: new Date().toISOString(),
      event: res.locals.event,
      method: req.method,
      area: knownArea,
      route: req.route?.path,
      status: res.statusCode,
      actor: req.user?.sub || res.locals.actor,
      target
    }));
  });
  next();
});

app.use(cors({
  origin: origin,
  methods: ["GET", "POST", "PUT", 'PATCH', "DELETE"],
}));

app.use(express.json({ limit: '16kb' }));
app.use('/api/v1', rateLimit({ windowMs: 60000, limit: 120 }));

app.use('/api/v1/albums', albumRoutes);
app.use('/api/v1/auth', authRoutes);
app.use('/api/v1/login', authRoutes);
app.post('/api/v1/register', ...register);
app.use('/api/v1/users', userRoutes);
app.use('/api/v1/lastfm', lastfmRoutes);

app.get("/ping", async (_req: Request, res: Response) => {
  res.json({
    message: "Album endpoint implemented",
  });
});

// Return safe responses for malformed JSON and other unexpected errors.
app.use((_req, res) => res.status(404).json({ message: 'Not found' }));
app.use((error: any, _req: Request, res: Response, next: NextFunction) => {
  if (res.headersSent) return next(error);
  if ([400, 413, 415].includes(error.status)) {
    return res.status(error.status).json({ message: 'Invalid request' });
  }
  res.status(500).json({ message: 'Service unavailable' });
});

export { app };