import { Request, Response } from 'express';
import { collections } from '../database';
import { User } from '../models/user';
import * as argon2 from 'argon2';
import { ObjectId, WithId, MongoServerError } from 'mongodb';
import { z } from 'zod';
import { seal, open, emailIndex } from '../security';


export function profile(user: WithId<User>) {
    const id = user._id.toHexString();
    return {
        _id: user._id,
        name: open(user.name, id + ':name'),
        email: open(user.email, id + ':email'),
        phonenumber: open(user.phonenumber, id + ':phone'),
        role: user.role,
        dateJoined: user.dateJoined,
        lastUpdated: user.lastUpdated
    };
}

export const createUser = async (req: Request, res: Response) => {
    const { name, phonenumber, email, password } = req.body;

    try {
        // The unique HMAC email index also prevents duplicate registrations.
        const _id = new ObjectId();
        const id = _id.toHexString();

        // Hash the password before storing
        const hashedPassword = await argon2.hash(password, { type: argon2.argon2id });

        const newUser: User & { _id: ObjectId } = {
            _id,
            name: seal(name, id + ':name'),
            phonenumber: seal(phonenumber, id + ':phone'),
            email: seal(email, id + ':email'),
            emailIndex: emailIndex(email),
            hashedPassword: hashedPassword,
            role: 'user',
            dateJoined: new Date(),
            lastUpdated: new Date(),
        };

        const result = await collections.users.insertOne(newUser);

        if (result) {
            res.locals.actor = result.insertedId.toString();
            return res.status(201).json({
                message: `User created successfully`,
                userId: result.insertedId
            });
        } else {
            return res.status(500).json({
                message: "Failed to create user"
            });
        }

    } catch (error) {
        if (error instanceof MongoServerError && error.code === 11000) {
            return res.status(409).json({ message: "Could not register with those details" });
        }
        console.error('Error creating user');
        return res.status(500).json({
            message: "Failed to create user"
        });
    }
};

export const getUsers = async (req: Request, res: Response) => {
    try {
        // Never return hashedPassword to the client
        const users = await collections.users
            .find({}, { projection: { hashedPassword: 0, emailIndex: 0, session: 0 } })
            .limit(200)
            .toArray();
        res.status(200).json(users.map(profile));
    } catch (error) {
        console.error("Error fetching users");
        res.status(500).json({ error: "Unable to fetch users" });
    }
};

export const getUserById = async (req: Request, res: Response) => {
    const id = req.params['id'] as string;

    if (!ObjectId.isValid(id)) {
        return res.status(400).json({ error: "Invalid user id format" });
    }

    res.locals.target = id;

    // Only the account owner or an administrator can read this profile
    if (req.user!.role !== 'admin' && req.user!.sub !== new ObjectId(id).toHexString()) {
        return res.status(403).json({ error: "Access denied" });
    }

    try {
        const user = await collections.users.findOne(
            { _id: new ObjectId(id) },
            { projection: { hashedPassword: 0, emailIndex: 0, session: 0 } }
        );

        if (!user) {
            return res.status(404).json({ error: "Unable to find user" });
        }

        res.status(200).json(profile(user));
    } catch (error) {
        console.error("Error fetching user");
        res.status(500).json({ error: "Unable to fetch user" });
    }
};

export const deleteUser = async (req: Request, res: Response) => {
    const id = req.params['id'] as string;

    try {
        if (!ObjectId.isValid(id)) {
            return res.status(400).json({ error: "Invalid user id format" });
        }

        res.locals.target = id;

        // Prevent deleting the account used to perform admin 
        if (req.user!.sub === new ObjectId(id).toHexString()) {
            return res.status(403).json({ error: "Cannot delete your own admin account" });
        }
        const result = await collections.users.deleteOne({ _id: new ObjectId(id) });

        if (result.deletedCount === 0) {
            return res.status(404).json({ error: "Unable to find user" });
        }

        await collections.albums.deleteMany({ ownerId: new ObjectId(id) });
        res.status(200).json({ message: "User deleted successfully" });
    } catch (error) {
        console.error("Error deleting user");
        res.status(500).json({ error: "Unable to delete user" });
    }
};

export const updateRole = async (req: Request, res: Response) => {
    const id = req.params['id'] as string;
    if (!ObjectId.isValid(id)) {
        return res.status(400).json({ error: "Invalid user id format" });
    }

    res.locals.target = id;

    const validation = z.object({ role: z.enum(['user', 'admin']) }).strict().safeParse(req.body);
    if (!validation.success) {
        return res.status(400).json({ error: "Invalid role" });
    }
    if (req.user!.sub === new ObjectId(id).toHexString()) {
        return res.status(403).json({ error: "Cannot change your own role" });
    }

    try {
        const result = await collections.users.updateOne(
            { _id: new ObjectId(id) },
            { $set: { role: validation.data.role, lastUpdated: new Date() }, $unset: { session: '' } }
        );
        if (result.matchedCount === 0) {
            return res.status(404).json({ error: "Unable to find user" });
        }
        res.status(204).end();
    } catch (error) {
        console.error("Error updating role");
        res.status(500).json({ message: "Unable to update role" });
    }
};
