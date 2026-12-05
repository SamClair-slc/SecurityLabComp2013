import express, { urlencoded, type Express } from "express";
import mongoose from "mongoose";
import User from "./models/user";
import cors from "cors";
import jwt from "jsonwebtoken";
import bcrypt from "bcrypt";
import "dotenv/config"; 
import { request } from "node:http";

const server: Express = express();
const port: number = 3000;
const { MONGO_URI, JWT_SECRET } = process.env;

server.use(urlencoded({ extended: true }));
server.use(express.json());
server.use(cors());

if (!MONGO_URI || !JWT_SECRET)
  throw new Error("Mongo URI nor JWT Secret do not exist in the .env file");


mongoose
  .connect(MONGO_URI)
  .then(() =>
    server.listen(port, () =>
      console.log(`Connected to DB\nServer listening on port ${port}`),
    ),
  )
  .catch((error) => console.log(error));

server.get("/users", async (request, response) => {
  try {
    const users = await User.find();
    response.status(200).send(users);
  } catch (error) {
    console.log(error);
    response.status(500).send(error);
  }
});

server.post("/register", async (request, response) => {
  const { username, password } = request.body;
  try {
    const hashedPassword = await bcrypt.hash(password, 10);
    const newUser = new User({ username, password: hashedPassword });
    await newUser.save();
    response
      .status(200)
      .send({ message: `User ${username} is successfully created` });
  } catch (error) {
    if (
      error instanceof mongoose.mongo.MongoServerError &&
      error.code === 11000
    ) {
      return response.status(409).json({
        message: "That username already exists. Please choose another.",
      });
    }

    console.error(error);
    return response.status(500).json({
      message: "Unable to register. Please try again.",
    });
  }
});

server.post("/login", async (request, response) => {
  const { username, password } = request.body;
  try {
    const loginUser = await User.findOne({ username });
    if (!loginUser) {
      return response.status(400).send({ message: "Username not found" });
    }

    const matchPassword = await bcrypt.compare(password, loginUser.password);
    if (!matchPassword) {
      return response
        .status(400)
        .send({ message: "Incorrect username or password" });
    }

    const jwtToken = jwt.sign({ id: loginUser._id, username }, JWT_SECRET, {
      expiresIn: "1h",
    });
    return response
      .status(200)
      .send({ message: "User authenticated", token: jwtToken });
  } catch (error) {
    console.log(error);
    response.status(500).send(error);
  }
});
