import { Request, Response, NextFunction } from "express";
import { verify as jwtVerify } from 'jsonwebtoken';
import { ObjectId } from 'mongodb';
import { collections } from '../database';
import { signingKey } from '../security';

const JWT_SECRET = signingKey;

// Extend Express Request type so req.user is available in controllers
declare global {
    namespace Express {
        interface Request {
            user?: {
                sub: string;
                role: string;
                session: string;
            };
        }
    }
}

export const validJWTProvided = async (
    req: Request,
    res: Response,
    next: NextFunction
) => {
    const authHeader = req.headers.authorization;

    if (!authHeader || !authHeader.startsWith('Bearer ')) {
        return res.status(401).json({ message: 'No token provided' });
    }

    const token = authHeader.slice(7);

    try {
        const decoded = jwtVerify(token, JWT_SECRET, {
            algorithms: ['HS256'],
            issuer: 'album-api',
            audience: 'album-ui'
        });

        if (typeof decoded === 'string' || !decoded.sub || !ObjectId.isValid(decoded.sub)
            || !decoded.exp || !decoded.jti) {
            return res.status(401).json({ message: 'Invalid or expired token' });
        }

        const user = await collections.users.findOne(
            { _id: new ObjectId(decoded.sub), session: decoded.jti },
            { projection: { role: 1 } }
        );

        if (!user) {
            return res.status(401).json({ message: 'Invalid or expired token' });
        }

        req.user = {
            sub: user._id.toHexString(),
            role: user.role,
            session: decoded.jti
        };

        next();
    } catch (error) {
        return res.status(401).json({ message: 'Invalid or expired token' });
    }
};

// Must be used AFTER validJWTProvided in the middleware chain
export const isAdmin = (
    req: Request,
    res: Response,
    next: NextFunction
) => {
    if (!req.user) {
        return res.status(401).json({ message: 'Not authenticated' });
    }

    if (req.user.role !== 'admin') {
        return res.status(403).json({ message: 'Admin access required' });
    }

    next();
};