import express, { Router } from 'express';
import { validate } from '../middleware/validate.middleware';
import { createUserSchema } from '../models/user';
import { createUser, getUsers, getUserById, deleteUser, updateRole } from '../controllers/user';
import { validJWTProvided, isAdmin } from '../middleware/auth.middleware';
import { rateLimit } from 'express-rate-limit';

const router: Router = express.Router();

// Public - anyone can register
export const register = [rateLimit({ windowMs: 60000, limit: 5 }), validate(createUserSchema), createUser];
router.post('/', ...register);

// Protected - must be logged in
router.get('/', validJWTProvided, isAdmin, getUsers);
router.get('/:id', validJWTProvided, getUserById);
router.patch('/:id/role', validJWTProvided, isAdmin, updateRole);
router.delete('/:id', validJWTProvided, isAdmin, deleteUser);

export default router;