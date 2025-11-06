require("dotenv").config(); // to access env variables
let marked;
(async () => {
  const m = await import("marked");
  marked = m.marked;   // marked is a esmodule not common js so cant use "require"
})();//to allow for use of html tags in post
const jwt = require("jsonwebtoken"); //after installing jwt and dotenv
const sanitizeHTML = require("sanitize-html"); //used to remove html while creating post
const express = require("express"); //pulling that express package into our file
const bcrypt = require("bcrypt"); //for hashing user pswd
const cookieParser = require("cookie-parser"); //for decoding cookie
const db = require("better-sqlite3")("mydb.db"); //created our database
db.pragma("journal_mode = WAL"); //better performance

//database setup
const mytables = db.transaction(() => {
  db.prepare(
    `
    CREATE TABLE IF NOT EXISTS users(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username STRING NOT NULL UNIQUE,
    password STRING NOT NULL 
    )
    `
  ).run();
  db.prepare(
    `
    CREATE TABLE IF NOT EXISTS posts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    createdDate TEXT,
    title STRING NOT NULL,
    body TEXT NOT NULL,
    authorid INTEGER,
    FOREIGN KEY (authorid) REFERENCES users (id)
    )
  `
  ).run();
});

mytables(); //running our table
//database setup ends

const app = express(); //calling the function

// to write the html text he used template engine
// so in new terminal install ejs
// then app set view engine and ejs
app.set("view engine", "ejs");
// to use the simple css, then installed ejs extension
app.use(express.static("public"));
//to write only req.body in appost for reading user input details
app.use(express.urlencoded({ extended: false }));
app.use(cookieParser());

// globally declaring errors by creating a middleware
//res.locals is a special object that allows you to store variables that are accessible in your views (like EJS or Pug templates).
//res.locals.errors = [] initializes an empty array of errors for every request.
//next() tells Express to move to the next middleware or route handler.

app.use(function (req, res, next) {
  // make our markdown function available
  res.locals.filterUserHTML = function (content) {
    return sanitizeHTML(marked.parse(content), {//converts incoming string to html
      allowedTags: ["p", "br", "ul", "li", "ol", "strong", "bold", "i", "em", "h1", "h2", "h3", "h4", "h5", "h6"],
      allowedAttributes: {}
    })
  }

  res.locals.errors = [];
  //try to decode incoming cookie
  try {
    const decoded = jwt.verify(req.cookies.ourSimpleApp, process.env.JWTSECRET);
    req.user = decoded; //it will contain the color, id ,name, expiry
  } catch (err) {
    req.user = false;
  }

  res.locals.user = req.user; //so we can also access it from any ejs template
  console.log(req.user); //this is what is displayed in console
  //   {
  //   exp: 1754474219,
  //   skyColor: 'blue',
  //   userid: 3,
  //   username: 'joedoe',
  //   iat: 1754387819
  // }

  next();
});

//when visiting a site use get
app.get("/", (req, res) => {
  //res.send("Hello")
  if (req.user) {//if cookie is verifed show dashboard else homepage
    const postsStatement = db.prepare("SELECT * FROM posts WHERE authorid = ? ORDER BY createdDate DESC")
    const posts = postsStatement.all(req.user.userid)
    return res.render("dashboard", { posts });//shows dashboard view along with posts array
  }
  res.render("homepage");
});

//creating a route for login url
// this will render login ejs file
app.get("/login", (req, res) => {
  res.render("login");
});

//route for logout form
app.get("/logout", (req, res) => {
  res.clearCookie("ourSimpleApp");
  res.redirect("/"); //clear the cookie and redirect to home page
});

//middleware to check if u are logged in before creating post
function mustBeLoggedIn(req, res, next) {
  if (req.user) {
    //true means logged in
    return next();
  }
  return res.redirect("/");
}
//loads the create post page
app.get("/create-post", mustBeLoggedIn, (req, res) => {
  res.render("create-post");
});
//to make sure post is valid
function sharedPostValidation(req) {
  const errors = [];

  if (typeof req.body.title !== "string") req.body.title = ""; //if not string then make it empty
  if (typeof req.body.body !== "string") req.body.body = "";

  // trim - sanitize or strip out html
  req.body.title = sanitizeHTML(req.body.title.trim(), {
    allowedTags: [],
    allowedAttributes: {},
  }); //avoids xss attacks
  req.body.body = sanitizeHTML(req.body.body.trim(), {
    allowedTags: [],
    allowedAttributes: {},
  });

  if (!req.body.title) errors.push("You must provide a title."); //if empty
  if (!req.body.body) errors.push("You must provide content.");

  return errors;
}
//edit-post get request
app.get("/edit-post/:id", mustBeLoggedIn, (req, res) => {
  // try to look up the post in question
  const statement = db.prepare("SELECT * FROM posts WHERE id = ?")
  const post = statement.get(req.params.id)//accessing this :id 

  if (!post) {//if post no doesn't exist then redirect to homepage
    return res.redirect("/")
  }

  // if you're not the author, redirect to homepage
  if (post.authorid !== req.user.userid) {
    return res.redirect("/")
  }

  // otherwise, render the edit post template
  res.render("edit-post", { post })
})
//edit-post post request
app.post("/edit-post/:id", mustBeLoggedIn, (req, res) => {
  // try to look up the post in question
  const statement = db.prepare("SELECT * FROM posts WHERE id = ?")
  const post = statement.get(req.params.id)

  if (!post) {
    return res.redirect("/")
  }

  // if you're not the author, redirect to homepage
  if (post.authorid !== req.user.userid) {
    return res.redirect("/")
  }

  const errors = sharedPostValidation(req)

  if (errors.length) {
    return res.render("edit-post", { errors })
  }

  const updateStatement = db.prepare("UPDATE posts SET title = ?, body = ? WHERE id = ?")
  updateStatement.run(req.body.title, req.body.body, req.params.id)

  res.redirect(`/post/${req.params.id}`)
})
//for delete-post 
app.post("/delete-post/:id", mustBeLoggedIn, (req, res) => {
  // try to look up the post in question
  const statement = db.prepare("SELECT * FROM posts WHERE id = ?")
  const post = statement.get(req.params.id)

  if (!post) {
    return res.redirect("/")
  }

  // if you're not the author, redirect to homepage
  if (post.authorid !== req.user.userid) {
    return res.redirect("/")
  }

  const deleteStatement = db.prepare("DELETE FROM posts WHERE id = ?")
  deleteStatement.run(req.params.id)

  res.redirect("/")
})

//for new page after saving post
app.get("/post/:id", (req, res) => {//:id is a placeholder for any value in that position of the URL.
  //When a request comes in, Express will capture that value and make it available on req.params.id.
  //inner join is to get the username from users table using id from post table
  const statement = db.prepare("SELECT posts.*, users.username FROM posts INNER JOIN users ON posts.authorid = users.id WHERE posts.id = ?")
  const post = statement.get(req.params.id)

  if (!post) {//if post doesn't exist redirect to homepage
    return res.redirect("/")
  }
//if you are the author then only show edit and delete buttons
  const isAuthor = post.authorid === req.user.userid
  res.render("single-post", { post, isAuthor })
})
//when you click save post
app.post("/create-post", mustBeLoggedIn, (req, res) => {
  // console.log(req.body);//to see in console what user posted
  // //in console->  { title: 'hi', body: 'fdahonvjka;j' }
  // res.send("Thank You")
  const errors = sharedPostValidation(req)

  if (errors.length) {//if there are errors show them to user 
    return res.render("create-post", { errors })
  }
  //else save the post into db
  const ourStatement = db.prepare("INSERT INTO posts (title, body, authorid, createdDate) VALUES (?, ?, ?, ?)")
  const result = ourStatement.run(req.body.title, req.body.body, req.user.userid, new Date().toISOString())//query run so use run 
//now after saving the post we redirect user to /post/postno
  const getPostStatement = db.prepare("SELECT * FROM posts WHERE ROWID = ?")
  const realPost = getPostStatement.get(result.lastInsertRowid)//getting row no from db so use get
  res.redirect(`/post/${realPost.id}`)
});

//for the login form
app.post("/login", (req, res) => {
  let errors = [];
  if (typeof req.body.username !== "string") req.body.username = "";
  if (typeof req.body.password !== "string") req.body.password = "";
  //if it's empty then we dont have to check if its correct
  if (req.body.username.trim() == "") errors = ["Invalid username."];
  if (req.body.password == "") errors = ["Invalid password."];
  //if there are errors then show them
  if (errors.length) {
    return res.render("login", { errors });
  }
  //checking if this user is in db
  const usercheckstmnt = db.prepare("SELECT * FROM users WHERE USERNAME= ?");
  //filling in the ? from above statement
  //.get(...) → Runs the query and returns one single row (the first match).
  // If you wanted multiple rows, you’d use .all(...).
  // If you wanted to run without fetching, you’d use .run(...).
  const userinquestion = usercheckstmnt.get(req.body.username);

  if (!userinquestion) {
    //if not found in db
    errors = ["Wrong credentials."];
    return res.render("login", { errors });
  }
  //comparing input password and real password
  const matchornot = bcrypt.compareSync(
    req.body.password,
    userinquestion.password
  );
  if (!matchornot) {
    errors = ["Wrong credentials."];
    return res.render("login", { errors });
  }

  //if match then give them a cookie and redirect back to homepage, we pasted the cookie code from register route
  const ourTokenValue = jwt.sign(
    {
      exp: Math.floor(Date.now() / 1000) + 60 * 60 * 24,
      skyColor: "blue",
      userid: userinquestion.id, //changed these two
      username: userinquestion.username,
    },
    process.env.JWTSECRET
  ); //b is the private key which only we know, so we saved it in .env file
  //a will be object that we wish to encrypt having things like expiry time(1day) ,userid & username
  res.cookie("ourSimpleApp", ourTokenValue, {
    httpOnly: true, //only server can read js cant, prevents xss attacks
    secure: true, //site must use https
    sameSite: "strict", //no other site can use your cookie
    maxAge: 1000 * 60 * 60 * 24, //ms time for cookie expiry we have set 1 day
  });
  //jwt will give a secure value(b) which is send to backend everytime site is refreshed
  res.redirect("/"); //send them to homepage

  //if no error
  res.send("Thank You!!");
});

//for the registration form
app.post("/register", (req, res) => {
  // console.log(req.body)
  const errors = []; //we will push the error in this array
  if (typeof req.body.username !== "string") req.body.username = "";
  if (typeof req.body.password !== "string") req.body.password = "";
  //removes space from start and end of string
  req.body.username = req.body.username.trim();

  //validating username
  if (!req.body.username) errors.push("You must provide username");
  if (req.body.username && req.body.username.length < 3)
    errors.push("username must be greater than 3");
  if (req.body.username && req.body.username.length > 10)
    errors.push("username must be smaller than 10");
  if (req.body.username && !req.body.username.match(/^[a-zA-Z0-9]+$/))
    errors.push("username can only be letters and numbers");

  //check if username is already taken
  const usernamestmnt = db.prepare("SELECT * FROM users WHERE username=?");
  const usernamechk = usernamestmnt.get(req.body.username);
  if (usernamechk) errors.push("Username is already taken");

  //validating password
  if (!req.body.password) errors.push("You must provide password");
  if (req.body.password && req.body.password.length < 5)
    errors.push("password must be greater than 5");
  if (req.body.password && req.body.password.length > 15)
    errors.push("password must be smaller than 15");

  if (errors.length) {
    return res.render("homepage", { errors }); //if error then return
  }

  //no errors so save new user in db
  const salt = bcrypt.genSaltSync(10); //hashing the password
  req.body.password = bcrypt.hashSync(req.body.password, salt);

  const mystmnt = db.prepare(
    "INSERT INTO users (username,password) VALUES(?,?)"
  ); //This protects against SQL injection (?) is a placeholder
  const result = mystmnt.run(req.body.username, req.body.password); //input will be treated as string and so a malicious commmand wont run
  //below two statements are to get the user id from db table for the parameter of jwt token below
  const lookupStmnt = db.prepare("SELECT * FROM users WHERE ROWID = ?");
  const ourUser = lookupStmnt.get(result.lastInsertRowid);

  //and LOG him in by giving them a COOKIE
  const ourTokenValue = jwt.sign(
    {
      exp: Math.floor(Date.now() / 1000) + 60 * 60 * 24,
      skyColor: "blue",
      userid: ourUser.id,
      username: ourUser.username,
    },
    process.env.JWTSECRET
  ); //b is the private key which only we know, so we saved it in .env file
  //a will be object that we wish to encrypt having things like expiry time(1day) ,userid & username

  res.cookie("ourSimpleApp", ourTokenValue, {
    httpOnly: true, //only server can read js cant, prevents xss attacks
    secure: true, //site must use https
    sameSite: "strict", //no other site can use your cookie
    maxAge: 1000 * 60 * 60 * 24, //ms time for cookie expiry we have set 1 day
  });
  //jwt will give a secure value(b) which is send to backend everytime site is refreshed
  res.redirect("/"); //send them to homepage
});

app.listen(3000);
//installed nodemon to autoupdate changes to site.Then added "dev" : "nodemon server" in "scripts" in pkg.json
//now npm run dev instead of node server to run project
