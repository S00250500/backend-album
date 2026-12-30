import { Album } from './models/album';
import { User } from './models/user';
import { MongoClient, Db, Collection } from "mongodb";
import dotenv from "dotenv";

dotenv.config();

const connectionString: string = process.env.DB_CONN_STRING || "";
const dbName: string = process.env.DB_NAME || "";
let client: MongoClient | undefined;

export const collections = {} as { albums: Collection<Album>; users: Collection<User> };

if (connectionString == "") {
    throw new Error("No connection string in .env");
}
if (!/^AlbumSSD(_test_[a-f0-9]+)?$/.test(dbName)) {
    throw new Error("Use an isolated AlbumSSD database");
}


let db: Db;

export async function initDb(): Promise<void> {

    try {
        client = new MongoClient(connectionString, { serverSelectionTimeoutMS: 8000 });
        await client.connect();
        db = client.db(dbName);
        const albumsCollection: Collection<Album> = db.collection('secure_albums');
        const usersCollection: Collection<User> = db.collection('secure_users');
        collections.albums = albumsCollection;
        collections.users = usersCollection;
        await usersCollection.createIndex({ emailIndex: 1 }, { unique: true });
        await albumsCollection.createIndex({ ownerId: 1 });
        console.log('connected to database');

    }

    catch (error) {
      if (error instanceof Error) {
         console.error("MongoDB connection error:", error.name);
        }

      if (error && typeof error === "object" && "code" in error && typeof error.code === "number") {
         console.error("MongoDB error code:", error.code);
       }
      // Stop startup if secure storage is unavailable
      throw new Error("Unable to initialise the database");
    }

}
export async function closeDb(): Promise<void> {
    await client?.close();
    console.log("Database connection closed");
}
