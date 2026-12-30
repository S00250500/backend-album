import { ObjectId } from "mongodb";
import { z } from "zod";

export interface Album {
  id?: ObjectId;
  title: string;
  artist: string;
  rating?: number;
  acquiredDate: Date;
  isBorrowed: boolean;
  ownerId: ObjectId;
}

export const createAlbumSchema = z.object({
  title: z.string().trim().min(1).max(160).regex(/^[^\x00-\x1f]+$/),
  artist: z.string().trim().min(1).max(160).regex(/^[^\x00-\x1f]+$/),
  rating: z.number().min(1).max(5).optional(),
  acquiredDate: z.string().datetime().transform(value => new Date(value)),
  isBorrowed: z.boolean(),
}).strict();