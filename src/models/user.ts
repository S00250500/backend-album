import type { EncryptedField } from '../security';
import { allowedPassword } from '../password-policy';
import { ObjectId } from "mongodb";
import { z } from "zod";

export type Role = "admin" | "user";

export interface User {
    name: EncryptedField;
    phonenumber: EncryptedField;
    email: EncryptedField;
    id?: ObjectId;
    dateJoined?: Date;
    lastUpdated?: Date;
    hashedPassword: string;
    emailIndex: string;
    session?: string;
    role: Role;
}

export const createUserSchema = z.object({
    name: z.string().trim().min(3).max(80).regex(/^[^\x00-\x1f<>]+$/),
    phonenumber: z.string().trim().regex(/^(?:\+?[0-9 ()-]{7,24})?$/)
        .refine(value => !value || /^[0-9]{7,15}$/.test(value.replace(/\D/g, '')))
        .default(''),
    email: z.string().trim().max(254).email().toLowerCase(),
    password: z.string().min(15).max(128)
        .refine(value => value.trim().length >= 15)
        .refine(allowedPassword, 'Choose a less predictable passphrase'),
    // Age is checked on the server and DOB is not stored.
    dob: z.iso.date().refine(value => {
        const cutoff = new Date();
        cutoff.setUTCFullYear(cutoff.getUTCFullYear() - 18);
        return value <= cutoff.toISOString().slice(0, 10);
    })
}).strict();

export const loginSchema = z.object({
    email: z.string().trim().max(254).email().toLowerCase(),
    password: z.string().min(1).max(128),
}).strict();