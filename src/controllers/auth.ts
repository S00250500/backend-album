import { Request, Response } from 'express';
import { collections } from '../database';
import { User } from '../models/user';
import * as argon2 from 'argon2';
import { sign as jwtSign } from 'jsonwebtoken';
import { ObjectId, WithId } from 'mongodb';
import { randomUUID } from 'node:crypto';
import { signingKey, emailIndex } from '../security';
import { profile } from './user';

// Never use a default signing secret.
const JWT_SECRET = signingKey;
// An unknown account still performs a password hash check.
const dummyHash = argon2.hash(randomUUID(), { type: argon2.argon2id });

// WithId<User> is the correct MongoDB type — adds _id: ObjectId to User
const createAccessToken = (user: WithId<User>, session: string, expiresAt: number): string => {
    return jwtSign(
        {
            sub: user._id.toHexString(),
            jti: session,
            exp: expiresAt
        },
        JWT_SECRET,
        { algorithm: 'HS256', issuer: 'album-api', audience: 'album-ui' }
    );
};

export const handleLogin = async (req: Request, res: Response) => {
    const { email, password } = req.body;
    res.locals.event = "login_denied";

    try {
        // Find the account using its HMAC email index.
        const user = await collections.users.findOne({ emailIndex: emailIndex(email) });

        // Verify password with argon2, even if the account is unknown
        const passwordHash = user?.hashedPassword || await dummyHash;
        const passwordValid = await argon2.verify(passwordHash, password);

        if (!user || !passwordValid) {
            return res.status(401).json({ message: 'Invalid email or password' });
        }

        // A new login replaces the previous session. The token expires after 15 minutes
        const userProfile = profile(user);
        const session = randomUUID();
        const expiresAt = Math.floor(Date.now() / 1000) + 15 * 60;
        const result = await collections.users.updateOne(
            { _id: user._id, role: user.role },
            { $set: { session } }
        );
        if (!result.matchedCount) {
            return res.status(401).json({ message: 'Invalid email or password' });
        }
        const token = createAccessToken(user, session, expiresAt);
        res.locals.actor = user._id.toHexString();
        res.locals.event = 'login_success';

        // Return the profile separately from the token.
        return res.status(200).json({
            token,
            user: userProfile,
            expiresAt: expiresAt * 1000
        });

    } catch (error) {
        console.error('Login error');
        return res.status(500).json({ message: 'Login failed. Please try again.' });
    }
};

export const logout = async (req: Request, res: Response) => {
    try {
        await collections.users.updateOne(
            { _id: new ObjectId(req.user!.sub), session: req.user!.session },
            { $unset: { session: '' } }
        );
        res.locals.event = 'logout';
        res.sendStatus(204);
    } catch (error) {
        console.error('Logout error');
        res.status(500).json({ message: 'Logout failed' });
    }
};
