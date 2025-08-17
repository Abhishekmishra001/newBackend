const mongoose = require("mongoose");
const { createHmac, randomBytes } = require("crypto");
    
const userSchema = mongoose.Schema(
  {
    fullName: {
      type: String,
      required: true,
    },
    email: {
      type: String,
      required: true,
      unique: true,
    },
    salt: {
      type: String,
    },
    password: {
      type: String,
      required: true,
    },
    profileImageURL: {
      type: String,
      default: "/images/default.jpg",
    },
    role: {
      type: String,
      enum: ["USER", "ADMIN"],
      default: "USER",
    },
  },
  { timeStamps: true }
);

userSchema.pre("save", function (next) {
  const user = this;

  if (!user.isModified("password")) return;
  const salt = randomBytes(16).toString();
  const hashedPassword = createHmac("sha256", salt)
    .update(user.password)
    .digest("hex");
  this.salt = salt;
  this.password = hashedPassword;

  next();
});

userSchema.static("matchPassword",async function (email,password){
    const user = await this.fineOne({email})
    if(!user) throw new Error('User not found');

    const salt = user.salt;
    const hashedPassword = user.password

    const providedPassword = createHmac("sha256", salt)
    .update(password)
    .digest("hex")

    if(hashedPassword !== providedPassword) throw new Error('Password does not match.')
     return {...user,password:undefined,salt:undefined}
})

const User = mongoose.model("User", userSchema);

module.exports = User;
