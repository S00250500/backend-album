import { rateLimit } from 'express-rate-limit';
import { emailIndex } from '../security';
import { validJWTProvided } from '../middleware/auth.middleware';
import express, { Router } from 'express';
import { handleLogin, logout } from '../controllers/auth';
import { validate } from '../middleware/validate.middleware';
import { loginSchema } from '../models/user';

const router: Router = express.Router();

router.get('/', (_req, res) => {
    res.status(200).json({
        message: 'Auth endpoint - POST login credentials to authenticate',
        endpoints: {
            'POST /api/v1/auth': 'Login endpoint',
            'POST /api/v1/auth/login': 'Login endpoint (alternative)'
        }
    });
});


const ipLimit = rateLimit({
  windowMs: 60000,
  limit: 5,
  skipSuccessfulRequests: true,
  handler: (_req, res) => {
    res.locals.event = 'login_ip_limit';
    res.status(429).json({ message: 'Too many attempts. Please try again later.' });
  },
});

const accountLimit = rateLimit({
  windowMs: 5 * 60000,
  limit: 5,
  skipSuccessfulRequests: true,
  keyGenerator: (req) => emailIndex(req.body.email),
  handler: (_req, res) => {
    res.locals.event = 'login_account_limit';
    res.status(429).json({ message: 'Too many attempts. Please try again later.' });
  },
});
router.post('/', ipLimit, validate(loginSchema), accountLimit, handleLogin);
router.post('/login', ipLimit, validate(loginSchema), accountLimit, handleLogin);
router.post('/logout', validJWTProvided, logout);


export default router;

