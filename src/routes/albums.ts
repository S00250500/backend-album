import express, { Router } from 'express';
import {
  getAlbums,
  getAlbumById,
  createAlbum,
  updateAlbum,
  deleteAlbum,
  searchAlbums
} from '../controllers/album';
import { validJWTProvided } from '../middleware/auth.middleware';

const router: Router = express.Router();

// Saved collections are private - every read requires authentication
router.get('/', validJWTProvided, getAlbums);
router.get('/search', validJWTProvided, searchAlbums);
router.get('/:id', validJWTProvided, getAlbumById);

// Protected routes - must be logged in to write
router.post('/', validJWTProvided, createAlbum);
router.put('/:id', validJWTProvided, updateAlbum);
router.delete('/:id', validJWTProvided, deleteAlbum);

export default router;