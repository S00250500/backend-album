import { Request, Response } from 'express';
import { collections } from '../database';
import { Album } from '../models/album';
import { ObjectId } from 'mongodb';
import { createAlbumSchema } from '../models/album';

export const getAlbums = async (req: Request, res: Response) => {
  try {
    // Administrators may see all records. Members may only see their own
    const query: { ownerId?: ObjectId } = {};
    if (req.user!.role !== 'admin') {
      query.ownerId = new ObjectId(req.user!.sub);
    }

    const albums = await collections.albums.find(query).limit(200).toArray();
    res.status(200).json(albums);
  } catch (error) {
    console.error("Error fetching albums");
    res.status(500).send("Unable to fetch albums");
  }
};

export const getAlbumById = async (req: Request, res: Response) => {
  const id = req.params['id'] as string;

  if (!ObjectId.isValid(id)) {
    return res.status(400).send("Invalid album id format");
  }
  res.locals.target = id;

  try {
    const query: { _id: ObjectId; ownerId?: ObjectId } = { _id: new ObjectId(id) };
    if (req.user!.role !== 'admin') {
      query.ownerId = new ObjectId(req.user!.sub);
    }
    const album = await collections.albums.findOne(query);

    if (!album) {
      return res.status(404).send("Unable to find album");
    }

    res.status(200).json(album);
  } catch (error) {
    console.error("Error retrieving album");
    res.status(500).send("Server error retrieving album");
  }
};

export const createAlbum = async (req: Request, res: Response) => {
  const validation = createAlbumSchema.safeParse(req.body);

  if (!validation.success) {
    return res.status(400).json({
      error: "Validation failed",
      details: "Check the submitted album fields"
    });
  }

  const validated = validation.data;

  const newAlbum: Album = {
    title: validated.title,
    artist: validated.artist,
    rating: validated.rating,
    acquiredDate: validated.acquiredDate,
    isBorrowed: validated.isBorrowed,
    ownerId: new ObjectId(req.user!.sub) // Ownership comes from the authenticated user
  };

  try {
    const result = await collections.albums.insertOne(newAlbum);
    res.locals.target = result.insertedId.toString();

    res
      .status(201)
      .location(result.insertedId.toString())
      .json({ message: `Created a new album with id ${result.insertedId}` });

  } catch (error) {
    console.error("Error creating album");
    res.status(500).send("Unable to create new album.");
  }
};

export const updateAlbum = async (req: Request, res: Response) => {
  const id = req.params['id'] as string;

  if (!ObjectId.isValid(id)) {
    return res.status(400).send("Invalid album id format");
  }

  res.locals.target = id;

  const validation = createAlbumSchema.safeParse(req.body);

  if (!validation.success) {
    return res.status(400).json({
      error: "Validation failed",
      details: "Check the submitted album fields"
    });
  }

  const updatedData = validation.data;

  try {
    const query: { _id: ObjectId; ownerId?: ObjectId } = { _id: new ObjectId(id) };
    if (req.user!.role !== 'admin') {
      query.ownerId = new ObjectId(req.user!.sub);
    }
    const update = { $set: updatedData };

    const result = await collections.albums.updateOne(query, update);

    if (result.matchedCount === 0) {
      return res.status(404).send("Unable to find album");
    }

    res.status(200).json({ message: "Album updated successfully" });

  } catch (error) {
    console.error("Error updating album");
    res.status(500).send("Unable to update album.");
  }
};

export const deleteAlbum = async (req: Request, res: Response) => {
  const id = req.params['id'] as string;

  if (!ObjectId.isValid(id)) {
    return res.status(400).send("Invalid album id format");
  }
  res.locals.target = id;

  try {
    const query: { _id: ObjectId; ownerId?: ObjectId } = { _id: new ObjectId(id) };
    if (req.user!.role !== 'admin') {
      query.ownerId = new ObjectId(req.user!.sub);
    }

    const result = await collections.albums.deleteOne(query);

    if (result.deletedCount === 0) {
      return res.status(404).send("Unable to find album");
    }

    res.status(200).json({ message: "Album deleted successfully" });

  } catch (error) {
    console.error("Error deleting album");
    res.status(500).send("Unable to delete album.");
  }
};

export const searchAlbums = async (req: Request, res: Response) => {
  const query = req.query.query;

  // Basic validation
  if (typeof query !== "string" || !query.trim() || query.length > 80 || query.includes("\0")) {
    return res.status(400).json({ message: "Enter a search term of 1 to 80 characters" });
  }

  try {
    const sanitizedQuery = query.trim().replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const filter: { ownerId?: ObjectId } = {};
    if (req.user!.role !== 'admin') {
      filter.ownerId = new ObjectId(req.user!.sub);
    }

    const albums = await collections.albums.find({
      ...filter,
      $or: [
        { title: { $regex: sanitizedQuery, $options: "i" } },
        { artist: { $regex: sanitizedQuery, $options: "i" } }
      ]
    }).limit(100).maxTimeMS(1500).toArray();

    res.status(200).json(albums);
  } catch (error) {
    console.error("Album search failed");
    res.status(500).json({ message: "Album search failed" });
  }
};
