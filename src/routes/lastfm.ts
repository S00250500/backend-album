import express, { Router } from 'express';
import { searchAlbumsLastFm, getAlbumDetailsLastFm, getTrendingAlbums } from '../controllers/lastfm';

const router: Router = express.Router();

// Reject malformed or oversized inputs and skip calls when no key is configured.
router.use((req, res, next) => {
    if (!process.env.LASTFM_API_KEY) {
        return res.status(503).json({ message: "Last.fm is not configured" });
    }
    for (const value of Object.values(req.query)) {
        if (typeof value !== 'string' || !value.trim() || value.length > 160) {
            return res.sendStatus(400);
        }
    }
    next();
});

// Both routes are PUBLIC — no JWT required
router.get('/search', searchAlbumsLastFm);
router.get('/details', getAlbumDetailsLastFm);
router.get('/trending', getTrendingAlbums);

export default router;